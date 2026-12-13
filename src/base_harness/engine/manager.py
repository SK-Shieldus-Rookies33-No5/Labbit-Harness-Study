"""Framework-independent RunManager for starting, inspecting, cancelling, and reading runs."""

from __future__ import annotations

import copy
import json
import logging
import re
import secrets
import sqlite3
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, RLock, get_ident
from typing import Any
from uuid import uuid4

from base_harness import run_lock
from base_harness.errors import (
    EngineError,
    PlanningError,
    RevisionReadError,
    RunStateConflict,
    _CancellationClosed,
)
from base_harness.private_files import (
    PathUntrusted,
    PinnedRunDir,
    PlatformUnsupported,
    platform_supported,
)
from base_harness.protocols import RunExporter
from base_harness.redaction import sanitize_output
from base_harness.run_checkpoint import (
    CheckpointStore,
    CheckpointWriter,
    CloseReason,
    NoStoreReason,
)
from base_harness.run_db import NAME, RunDB, active_connection, publication
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    EngineEvent,
    EngineEventType,
    EngineRunResult,
    EngineStopReason,
    EventPage,
    EvidenceSnapshot,
    ExplorationState,
    ExportArtifact,
    ExportFormat,
    ObjectiveOutcome,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunSnapshot,
    VulnerabilityRecord,
    freeze_mapping,
    redact_event_data,
    to_jsonable,
)
from base_harness.types import RunOperationResult as RunOperationResult

from . import recovery as _recovery
from .checkpoint import RecoveryRefused, compat_document, spec_shape_digest
from .managed_run import _ManagedRun as _ManagedRun
from .pause import DEFAULT_MAX_TOTAL_PAUSE_S, PauseControl
from .runtime import (
    CancellationToken,
    ExplorationEngine,
    _accepts_keyword,
    unconfirmed_required_work,
)

EngineFactory = Callable[[ObjectiveSpec, Path], ExplorationEngine]
# ENH-06: the compatibility document, the capability digest and a configuration error code of
# the engine the factory would build for a spec, computed without building it.
EngineDescriber = Callable[[ObjectiveSpec], tuple[bytes, str, str]]
CompletionHook = Callable[[EngineRunResult, Path], tuple[Mapping[str, str], str]]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


@contextmanager
def _failure_publication(entry):
    """If failure reporting itself rolls back, leave a terminal in-memory failure."""
    with entry.lock:
        committed = (entry.last_seq, entry.finished_event)
        try:
            with publication(entry.events_path):
                conn = active_connection(entry.events_path)
                seq, finished = conn.execute(
                    "SELECT coalesce(max(seq),0),coalesce(max(event='engine_run_finished'),0) "
                    "FROM public_events"
                ).fetchone()
                committed = (seq, bool(finished))
                entry.last_seq, entry.finished_event = committed
                yield
        except BaseException as exc:
            entry.last_seq, entry.finished_event = committed
            entry.status = RunLifecycleStatus.FAILED
            entry.result = None
            entry.stop_reason = None
            entry.active_intent_ids = ()
            entry.ended_at = _utc_now_iso()
            entry.error = f"failure publication unavailable: {type(exc).__name__}"
            if not isinstance(exc, Exception):
                raise


_EVENT_ADDED_SNAPSHOTS_CAP = 50
_EVENT_OUTCOMES_CAP = 100


def _revision_event_summary(revision: Any) -> dict[str, Any]:
    """Capped, JSON-safe summary of a duck-typed report revision for event payloads."""
    outcomes = []
    for outcome in tuple(getattr(revision, "vulnerability_outcomes", ()) or ())[
        :_EVENT_OUTCOMES_CAP
    ]:
        status = getattr(outcome, "status", "")
        outcomes.append(
            {
                "vulnerability_id": str(getattr(outcome, "vulnerability_id", "")),
                "status": str(getattr(status, "value", status)),
                "accepted_count": int(getattr(outcome, "accepted_count", 0) or 0),
                "rejected_count": int(getattr(outcome, "rejected_count", 0) or 0),
            }
        )
    added_ids = [
        str(getattr(s, "snapshot_id", s))
        for s in tuple(getattr(revision, "added_snapshots", ()) or ())[:_EVENT_ADDED_SNAPSHOTS_CAP]
    ]
    return {
        "revision": int(getattr(revision, "revision", 0) or 0),
        "added_snapshot_ids": added_ids,
        "vulnerability_outcomes": outcomes,
        "issues_count": len(tuple(getattr(revision, "issues", ()) or ())),
    }


class RunManager:
    """Thread-safe, framework-independent service boundary for isolated iterative runs.

    State ownership & concurrency semantics:
    - Each run owns its own `_ManagedRun` lock, `CancellationToken`, event sequence, and directory.
    - Background runs execute on a bounded `ThreadPoolExecutor(max_workers=max_concurrent_runs)`.
    - Before the settlement cutoff, a new `cancel_run` transitions the run to
      `CANCEL_REQUESTED` and signals `CancellationToken`; already terminal runs (`COMPLETED`,
      `FAILED`, `CANCELLED`) preserve their terminal status. Blocking I/O inside an active
      handler is not forcibly terminated. A first request during publication raises EngineError.
    - `pause_run` / `resume_run` toggle the run's `PauseControl`; the engine parks only at safe
      checkpoints, and snapshots project `PAUSE_REQUESTED` / `PAUSED` onto an active run
      (never terminal). `cancel_run` wakes a paused run so cancellation proceeds at once.
    """

    def __init__(
        self,
        engine_or_factory: ExplorationEngine | EngineFactory,
        *,
        out_dir: Path = Path("runs"),
        max_concurrent_runs: int = 4,
        exporter: RunExporter | None = None,
        on_run_complete: CompletionHook | None = None,
        summary_credentials: Callable[[], tuple[str, ...]] = tuple,
        objective_secrets: tuple[str, ...] = (),
        update_report: Callable[..., Any] | None = None,
        revalidate: Callable[..., Any] | None = None,
        search_traffic: Callable[..., Any] | None = None,
        search_traffic_page: Callable[..., Any] | None = None,
        report_history: Callable[[str, Path], Any] | None = None,
        revision_view: Callable[..., dict] | None = None,
        _revision_export: Callable[..., bytes] | None = None,
        on_run_cleanup: Callable[[Path], None] | None = None,
        read_only: bool = False,
        archive_snapshot: Callable[[RunDB, str], RunSnapshot | None] | None = None,
        archive_state: Callable[[RunDB, str], ExplorationState | None] | None = None,
        max_total_pause_s: float = DEFAULT_MAX_TOTAL_PAUSE_S,
        describe_engine: EngineDescriber | None = None,
    ) -> None:
        # ENH-06: None means this manager cannot recover a run (rows 15 to 17 cannot be checked).
        self._describe_engine = describe_engine
        self._pending_bindings: dict[str, str] = {}
        if type(max_concurrent_runs) is not int or max_concurrent_runs < 1:
            raise ValueError("max_concurrent_runs must be a positive integer")
        PauseControl(max_total_pause_s=max_total_pause_s)  # validate once, up front
        self._max_total_pause_s = max_total_pause_s
        self._factory: EngineFactory = (
            (lambda _spec, _dir: engine_or_factory)
            if isinstance(engine_or_factory, ExplorationEngine)
            else engine_or_factory
        )
        # Pin the trusted configuration path before appending untrusted run/archive names.
        self._out_dir = Path(out_dir).resolve()
        self._read_only = read_only
        self._archive_snapshot = archive_snapshot if read_only else None
        self._archive_state = archive_state if read_only else None
        self._exporter = exporter
        self._on_run_complete = on_run_complete
        self._summary_credentials = summary_credentials
        self._objective_secrets = objective_secrets
        self._update_report = update_report
        self._revalidate = revalidate
        self._search_traffic = search_traffic
        self._search_traffic_page = search_traffic_page
        self._revision_view = revision_view
        self._revision_export = _revision_export
        self._report_history = report_history
        self._on_run_cleanup = on_run_cleanup
        self._runs: dict[str, _ManagedRun] = {}
        self._recovering: dict[str, _ManagedRun] = {}
        self._archives: dict[str, Path] = {}
        self._table_lock = RLock()
        self._pool = ThreadPoolExecutor(max_workers=max_concurrent_runs)
        self._closed = False

    def _id_taken(self, run_id: str) -> bool:
        """Called under the table lock, including while recovery owns an unpublished ID."""
        return run_id in self._runs or run_id in self._archives or run_id in self._recovering

    def start_run(
        self,
        spec: ObjectiveSpec | str,
        *,
        run_id: str | None = None,
        out_dir: Path | None = None,
        background: bool = False,
        documents: Mapping[str, bytes] | None = None,
        engine_setup: Callable[[ExplorationEngine], None] | None = None,
        after_run: Callable[[EngineRunResult, Path], None] | None = None,
        recovery_binding: str | None = None,
    ) -> RunSnapshot:
        """Register and execute an isolated iterative run synchronously or in the background.

        ENH-06: `recovery_binding` is the SHA-256 of the effective record the entry point wrote
        into the run directory. A run without one gets no checkpoint store (`unbound_source`).
        """
        if recovery_binding is None:
            with self._table_lock:
                recovery_binding = self._pending_bindings.pop(run_id or "", None)
        if recovery_binding is not None and not (
            isinstance(recovery_binding, str) and re.fullmatch(r"[0-9a-f]{64}", recovery_binding)
        ):
            raise ValueError("recovery_binding must be a SHA-256 hex digest")
        if self._read_only:
            raise EngineError("run creation is disabled for an archive reader")
        if engine_setup is not None and not callable(engine_setup):
            raise TypeError("engine_setup must be callable")
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        effective_run_id = run_id if run_id is not None else uuid4().hex
        if not isinstance(effective_run_id, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", effective_run_id
        ):
            raise ValueError("run_id must be a safe identifier of 1 to 128 characters")
        base_dir = Path(out_dir).resolve() if out_dir is not None else self._out_dir
        run_dir = base_dir / effective_run_id
        if documents:
            import hashlib

            from base_harness.documents import pin_document

            if objective_spec.document_hashes:
                raise ValueError("document inputs must be pinned once")
            hashes = {
                identifier: hashlib.sha256(data).hexdigest()
                for identifier, data in documents.items()
                if type(data) is bytes
            }
            if len(hashes) != len(documents):
                raise ValueError("document input must be immutable bytes")
            objective_spec = replace(objective_spec, document_hashes=hashes)

        with self._table_lock:
            if self._closed:
                raise EngineError("RunManager has been shut down")
            if self._id_taken(effective_run_id):
                raise EngineError(f"run already exists: {effective_run_id}")
            entry = _ManagedRun(
                run_id=effective_run_id,
                objective=objective_spec,
                run_dir=run_dir,
                cancel_token=CancellationToken(),
                engine_setup=engine_setup,
                pause_control=PauseControl(max_total_pause_s=self._max_total_pause_s),
            )
            entry.recovery_binding = recovery_binding
            run_dir.mkdir(parents=True, exist_ok=True)
            if (
                run_dir.is_symlink()
                or entry.events_path.exists()
                or (run_dir / ".permission-review.jsonl").exists()
                or (run_dir / ".permission-review.jsonl").is_symlink()
            ):
                raise EngineError(f"unsafe or previously recorded run: {effective_run_id}")
            pinned: list[str] = []
            try:
                if documents:
                    for identifier, data in documents.items():
                        pin_document(run_dir, identifier, data)
                        pinned.append(identifier)
                # ENH-06 (5.1): the writer lock is taken before run.sqlite3 exists, so no prober
                # sees this archive without it. None (no flock, or a name already there): the run
                # proceeds without a checkpoint store.
                if not entry.events_path.exists():
                    entry.run_lock = run_lock.acquire_new(run_dir)
                if background:
                    # A refused submission must not leave a new, unusable ledger on disk.
                    self._submit(entry, after_run)
                # Reserve across manager processes. A restart reads the archived ledger;
                # it does not schedule another job under an existing run identity.
                entry.ledger.path.touch(mode=0o600, exist_ok=False)
                entry.ledger.start(effective_run_id, objective_spec.criteria)
                RunDB(entry.events_path).initialize(effective_run_id)
            except BaseException as exc:
                self._finish_run(entry)
                for identifier in pinned:
                    (run_dir / ".documents" / identifier).unlink(missing_ok=True)
                if documents:
                    with suppress(OSError):
                        (run_dir / ".documents").rmdir()
                if isinstance(exc, FileExistsError):
                    raise EngineError(f"run ledger already exists: {effective_run_id}") from exc
                raise
            self._runs[effective_run_id] = entry

        if background:
            return copy.deepcopy(entry.snapshot())

        self._execute_run(entry, after_run)
        return copy.deepcopy(entry.snapshot())

    def run(
        self,
        spec: ObjectiveSpec | str,
        *,
        run_id: str | None = None,
        out_dir: Path | None = None,
        documents: Mapping[str, bytes] | None = None,
    ) -> EngineRunResult:
        """Start a synchronous run and return its final EngineRunResult."""
        snapshot = self.start_run(
            spec, run_id=run_id, out_dir=out_dir, background=False, documents=documents
        )
        result = self.get_result(snapshot.run_id)
        if result is None:
            raise EngineError(snapshot.error or "terminal result unavailable")
        return result

    def wait(self, run_id: str, *, timeout_s: float | None = None) -> RunSnapshot:
        """Wait for a run to reach a terminal state and return its snapshot."""
        entry = self._require(run_id)
        if not entry.done_event.wait(timeout=timeout_s):
            raise TimeoutError(f"run {run_id!r} did not finish within {timeout_s}s")
        return copy.deepcopy(entry.snapshot())

    def managed_status(self, run_id: str) -> RunLifecycleStatus:
        """Read only the in-memory lifecycle of a managed run."""
        entry = self._require(run_id)
        return entry.lifecycle_status()

    def get_snapshot(self, run_id: str) -> RunSnapshot:
        with self._table_lock:
            entry = self._runs.get(run_id)
        if entry:
            return copy.deepcopy(entry.snapshot())
        archive = self.archive(run_id)
        if self._archive_snapshot is not None:
            snapshot = self._archive_snapshot(archive, run_id)
            if snapshot is not None:
                return snapshot
        result = archive.result(run_id)
        metadata = archive.summary(run_id)
        decision = result.settlement
        state = result.state
        return RunSnapshot(
            run_id=run_id,
            objective=result.objective,
            status=RunLifecycleStatus(decision["status"]),
            stop_reason=EngineStopReason(decision["stop_reason"]),
            objective_outcome=ObjectiveOutcome(decision["objective_outcome"]),
            round_index=state.round_index,
            steps_used=state.steps_used,
            tool_calls_used=state.tool_calls_used,
            planner_steps_used=state.planner_steps_used,
            planner_tool_calls_used=state.planner_tool_calls_used,
            intents_scheduled=sum(len(d.intents) for d in state.decisions),
            intents_completed=state.intents_executed,
            findings_count=len(state.findings),
            vulnerabilities_count=len(result.vulnerabilities),
            evidence_snapshots_count=len(result.evidence_snapshots),
            error=result.error,
            started_at=result.started_at or metadata["started_at"],
            ended_at=result.ended_at or metadata["ended_at"],
            last_event_seq=metadata["last_event_seq"],
            settlement=decision,
            out_dir=str(archive.path.parent),
        )

    def read_public_report(self, run_id, fmt="json", *, revision=None, limit=32 << 20):
        return self.archive(run_id).report(run_id, fmt, revision, limit=limit)

    def list_runs(self, *, status: RunLifecycleStatus | None = None) -> tuple[RunSnapshot, ...]:
        with self._table_lock:
            entries = list(self._runs.values())
        snapshots = [copy.deepcopy(entry.snapshot()) for entry in entries]
        with self._table_lock:
            archives = tuple(self._archives)
        snapshots.extend(self.get_snapshot(run) for run in archives)
        if status is not None:
            snapshots = [snap for snap in snapshots if snap.status is status]
        return tuple(snapshots)

    def _publish_summary(self, entry: _ManagedRun, result: EngineRunResult) -> None:
        RunDB(entry.events_path).publish_summary(
            result, run_credentials=self._summary_credentials(),
            objective_secrets=self._objective_secrets,
        )

    def cancel_run(self, run_id: str, *, reason: str = "cancelled by caller") -> RunSnapshot:
        """Request cooperative cancellation while preserving any already-terminal status."""
        entry = self._require(run_id)
        with entry.lock:
            if entry.status.is_terminal:
                return copy.deepcopy(entry.snapshot())
            request = entry.cancel_token._request(reason)
            if request is None:
                raise _CancellationClosed(f"run {run_id} has not settled; cancellation is closed")
            if request is False:
                return copy.deepcopy(entry.snapshot())
            entry.permission_window.close()
            # A paused engine must not hold up cancellation: wake it now.
            entry.pause_control.wake()
            entry.status = RunLifecycleStatus.CANCEL_REQUESTED

            def publish_queued_cancel():
                ended = _utc_now_iso()
                decision = entry.ledger.settle(
                    entry.run_id, "cancelled", EngineStopReason.CANCELLED.value
                )
                seq = entry.last_seq + 1
                cancel_event = EngineEvent(
                    seq=seq,
                    ts=ended,
                    run_id=entry.run_id,
                    event=EngineEventType.CANCEL_REQUESTED.value,
                    data=redact_event_data({"reason": reason}),
                )
                finish_event = EngineEvent(
                    seq=seq + 1,
                    ts=ended,
                    run_id=entry.run_id,
                    event=EngineEventType.ENGINE_RUN_FINISHED.value,
                    data={
                        "status": RunLifecycleStatus.CANCELLED.value,
                        "stop_reason": EngineStopReason.CANCELLED.value,
                        "objective_outcome": ObjectiveOutcome.CANCELLED.value,
                        "settlement": decision,
                    },
                )
                RunDB(entry.events_path).append_events([
                    sanitize_output(to_jsonable(event)) for event in (cancel_event, finish_event)
                ])
                result = EngineRunResult(
                    run_id=entry.run_id,
                    objective=entry.objective,
                    status=RunLifecycleStatus.CANCELLED,
                    stop_reason=EngineStopReason.CANCELLED,
                    state=entry.state,
                    settlement=decision,
                    events_path=str(entry.events_path),
                    started_at=entry.started_at,
                    ended_at=ended,
                    error=reason,
                )
                self._publish_summary(entry, result)
                return result, finish_event.seq

            if entry.future is None or not entry.future.cancel():
                return copy.deepcopy(entry.snapshot())
            if entry.resume_plan is None:
                entry.engine_setup = None
                entry.cancel_token._close_for_settlement()
                try:
                    with publication(entry.events_path):
                        result, seq = publish_queued_cancel()
                    entry.result = result
                    entry.status = result.status
                    entry.stop_reason = result.stop_reason
                    entry.error = reason
                    entry.ended_at = result.ended_at
                    entry.last_seq = seq
                    entry.finished_event = True
                except BaseException as exc:
                    entry.status = RunLifecycleStatus.FAILED
                    entry.ended_at = _utc_now_iso()
                    entry.error = str(redact_event_data(str(exc) or type(exc).__name__))
                    raise
                finally:
                    self._finish_run(entry)
                return copy.deepcopy(entry.snapshot())

        # The queued recovery now belongs to this caller. The engine restores the public
        # projection and the interrupted tail before observing cancellation at round entry.
        self._execute_run(entry, None)
        return copy.deepcopy(entry.snapshot())

    def pause_run(self, run_id: str) -> RunSnapshot:
        """Ask an active run to pause at its next safe checkpoint.

        Valid only for a queued or running run that has no pending pause or cancellation and
        has not begun finalization/settlement (the engine closes the gate then); otherwise
        RunStateConflict. The snapshot reads `pause_requested` until the engine
        parks, then `paused`. Nothing in flight is interrupted.
        """
        entry = self._require(run_id)
        with entry.lock:
            status = entry.lifecycle_status()
            with self._table_lock:
                shutting_down = self._closed
            if (
                shutting_down
                or entry.pause_supported is False
                or status not in (RunLifecycleStatus.QUEUED, RunLifecycleStatus.RUNNING)
                or entry.cancel_token.is_cancelled()
                or not entry.pause_control.request_pause()
            ):
                raise RunStateConflict(
                    f"run {run_id} cannot be paused in state {status.value}"
                )
            return copy.deepcopy(entry.snapshot())

    def resume_run(self, run_id: str) -> RunSnapshot:
        """Clear a pending or active pause and wake the parked engine immediately.

        Valid only for a `pause_requested` or `paused` run; otherwise RunStateConflict.
        """
        entry = self._require(run_id)
        with entry.lock:
            status = entry.lifecycle_status()
            if status not in (
                RunLifecycleStatus.PAUSE_REQUESTED, RunLifecycleStatus.PAUSED
            ) or not entry.pause_control.request_resume():
                raise RunStateConflict(
                    f"run {run_id} cannot be resumed in state {status.value}"
                )
            return copy.deepcopy(entry.snapshot())

    def get_events(
        self,
        run_id: str,
        *,
        after_seq: int = 0,
        limit: int | None = None,
        intent_id: str | None = None,
    ) -> EventPage:
        """Return ordered events after `after_seq`, optionally filtered by `intent_id`."""
        if type(after_seq) is not int or after_seq < 0:
            raise ValueError("after_seq must be a non-negative integer")
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError("limit must be a positive integer")
        filtered = [
            EngineEvent(**row)
            for row in self.archive(run_id).events(
                run_id, after_seq, limit + 1 if limit is not None else None, intent_id
            )
        ]
        page = filtered[:limit] if limit is not None else filtered
        has_more = len(filtered) > len(page)
        next_cursor = page[-1].seq if page else after_seq
        return EventPage(
            run_id=run_id,
            events=tuple(page),
            next_cursor=next_cursor,
            has_more=has_more,
        )

    def get_state(self, run_id: str) -> ExplorationState:
        if run_id not in self._runs:
            archive = self.archive(run_id)
            if self._archive_state is not None:
                state = self._archive_state(archive, run_id)
                if state is not None:
                    return state
            return archive.result(run_id).state
        entry = self._require(run_id)
        with entry.lock:
            return copy.deepcopy(entry.state)

    def get_result(self, run_id: str) -> EngineRunResult | None:
        if run_id not in self._runs:
            return self.archive(run_id).result(run_id)
        entry = self._require(run_id)
        with entry.lock:
            return copy.deepcopy(entry.current_result())

    def get_artifacts(self, run_id: str) -> Mapping[str, Any]:
        """Return JSON-serializable, defensively frozen paths and artifacts for UI inspection."""
        if run_id not in self._runs:
            result = self.archive(run_id).result(run_id)
            return freeze_mapping(
                to_jsonable(
                    {
                        "run_id": run_id,
                        "status": result.status,
                        "stop_reason": result.stop_reason,
                        "objective_outcome": result.objective_outcome,
                        "settlement": result.settlement,
                        "reports": result.reports,
                        "vulnerabilities": result.vulnerabilities,
                        "evidence_snapshots": result.evidence_snapshots,
                        "exports": [],
                        "worker_artifacts": {},
                    }
                )
            )
        entry = self._require(run_id)
        with entry.lock:
            result = entry.current_result()
            return freeze_mapping(
                to_jsonable(
                    {
                        "run_id": entry.run_id,
                        "status": entry.status,
                        "stop_reason": entry.stop_reason,
                        "objective_outcome": result.objective_outcome if result else None,
                        "settlement": result.settlement if result else None,
                        "out_dir": str(entry.run_dir),
                        "events_path": result.events_path
                        if result is not None and result.events_path
                        else str(entry.events_path),
                        "reports": dict(result.reports) if result is not None else {},
                        "exports": list(entry.exports),
                        "worker_artifacts": {
                            intent_id: {
                                "worker_run_id": art.worker_run_id,
                                "log_path": art.log_path,
                                "transactions_path": art.transactions_path,
                                "reports": dict(art.reports),
                            }
                            for intent_id, art in (
                                result.worker_artifacts.items() if result is not None else ()
                            )
                        },
                        "vulnerabilities": list(
                            result.vulnerabilities if result is not None else entry.vulnerabilities
                        ),
                        "evidence_snapshots": list(
                            result.evidence_snapshots
                            if result is not None
                            else entry.evidence_snapshots
                        ),
                    }
                )
            )

    def search_traffic(
        self, run_id: str, *, vulnerability_id: str | None = None, **filters: Any
    ) -> Any:
        """Search durable traffic using the composition root's scoped reader.

        `vulnerability_id` derives intent/worker/target scope from that vulnerability record and
        cannot be combined with explicit intent_id/worker_run_id/target filters.
        """
        return self._search_scoped(self._search_traffic, run_id, vulnerability_id, filters)

    def search_traffic_page(
        self, run_id: str, *, vulnerability_id: str | None = None, **filters: Any
    ) -> Any:
        callback = self._search_traffic_page or self._search_traffic
        if "as_of_seq" in filters and self._search_traffic_page is None:
            raise NotImplementedError("as_of_seq is not configured")
        return self._search_scoped(callback, run_id, vulnerability_id, filters)

    def _search_scoped(
        self,
        callback: Callable[..., Any] | None,
        run_id: str,
        vulnerability_id: str | None,
        filters: dict[str, Any],
    ) -> Any:
        with self._table_lock:
            entry = self._runs.get(run_id)
        directory = entry.run_dir if entry else self.archive(run_id).path
        if callback is None:
            raise NotImplementedError("traffic search is not configured")
        if vulnerability_id is not None:
            scope_keys = ("intent_id", "worker_run_id", "target")
            if any(filters.get(key) is not None for key in scope_keys):
                raise ValueError(
                    "vulnerability_id cannot be combined with intent_id, worker_run_id, or target"
                )
            if entry:
                with entry.lock:
                    records = (
                        entry.result.vulnerabilities if entry.result else entry.vulnerabilities
                    )
                    record = next(
                        (
                            {
                                "intent_id": v.intent_id,
                                "worker_run_id": v.worker_run_id,
                                "finding": {"target": v.finding.target},
                            }
                            for v in records
                            if v.vulnerability_id == vulnerability_id
                        ),
                        None,
                    )
            else:
                records = json.loads(self.read_public_report(run_id))["vulnerabilities"]
                record = next(
                    (v for v in records if v["vulnerability_id"] == vulnerability_id), None
                )
            if record is None:
                raise EngineError(f"unknown vulnerability_id: {vulnerability_id}")
            filters = {
                **filters,
                "intent_id": record["intent_id"] or None,
                "worker_run_id": record["worker_run_id"] or None,
                "target": record["finding"]["target"] or None,
            }
            filters = {k: v for k, v in filters.items() if v is not None}
        return copy.deepcopy(callback(run_id, directory, **filters))

    def get_report_revision(self, run_id: str) -> Any | None:
        """Return the LATEST report revision recorded by this manager (deep copy).

        Intended for UI polling only. It is shared latest state, not per-call correlation:
        use `update_report_operation` / `revalidate_run_operation` to get the revision
        produced by one specific operation.
        """
        entry = self._require(run_id)
        with entry.lock:
            return copy.deepcopy(entry.last_report_revision)

    def read_report_revision(
        self, run_id: str, revision: int | None, item_id: str | None = None
    ) -> dict:
        """Resolve only the archive root; an unloaded run is never registered or resumed."""
        if self._revision_view is None:
            raise NotImplementedError("stored report revisions are not configured")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id) or ".." in run_id:
            raise ValueError("invalid run identifier")
        with self._table_lock:
            entry = self._runs.get(run_id)
            directory = entry.run_dir if entry is not None else self._out_dir / run_id
            mounted = self._archives.get(run_id)
        if mounted:
            return self._revision_view(
                mounted.parent, run_id, revision, item_id, False, archive_path=mounted
            )
        return self._revision_view(directory, run_id, revision, item_id, entry is not None)

    def export_report_revision(self, run_id: str, revision: int, fmt: str, limit: int) -> bytes:
        """Export a registered archive without fetching or reconstructing a live result."""
        if self._revision_export is None:
            raise NotImplementedError("stored revision exports are not configured")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id) or ".." in run_id:
            raise ValueError("invalid run identifier")
        with self._table_lock:
            entry = self._runs.get(run_id)
            directory = entry.run_dir if entry is not None else self._out_dir / run_id
        if entry is not None:
            with entry.lock:
                if not entry.status.is_terminal:
                    raise RevisionReadError(409, "run_not_finished")
        if run_id in self._archives:
            path = self._archives[run_id]
            return self._revision_export(
                path.parent, run_id, revision, fmt, limit, False, archive_path=path
            )
        return self._revision_export(directory, run_id, revision, fmt, limit, entry is not None)

    def get_report_history(self, run_id: str) -> Any:
        """Return the durable report revision history via the injected loader."""
        if self._report_history is None:
            raise NotImplementedError("report history is not configured")
        with self._table_lock:
            entry = self._runs.get(run_id)
        if entry is None:
            return self._report_history(run_id, self.archive(run_id).path)
        with entry.operation_lock:
            return copy.deepcopy(self._report_history(run_id, entry.run_dir))

    def update_report(self, run_id: str, **options: Any) -> EngineRunResult:
        """Bind evidence and persist a new report revision after a run settles."""
        return self.update_report_operation(run_id, **options).result

    def update_report_operation(self, run_id: str, **options: Any) -> RunOperationResult:
        """Like `update_report`, also returning the revision produced by THIS call."""
        return self._update_result(
            run_id, self._update_report, EngineEventType.REPORT_UPDATED.value, options
        )

    def revalidate_run(self, run_id: str, **options: Any) -> EngineRunResult:
        """Independently revalidate a settled run and retain evidence history."""
        return self.revalidate_run_operation(run_id, **options).result

    def revalidate_run_operation(self, run_id: str, **options: Any) -> RunOperationResult:
        """Like `revalidate_run`, also returning the revision produced by THIS call."""
        return self._update_result(
            run_id, self._revalidate, EngineEventType.REVALIDATION_COMPLETED.value, options
        )

    def _update_result(
        self,
        run_id: str,
        callback: Callable[..., Any] | None,
        event_name: str,
        options: Mapping[str, Any],
    ) -> RunOperationResult:
        entry = self._require(run_id)
        if callback is None:
            raise NotImplementedError(f"{event_name} is not configured")
        with entry.operation_lock:
            with entry.lock:
                if not entry.done_event.is_set() or entry.result is None:
                    raise EngineError(f"run {run_id!r} has not settled")
                if event_name == EngineEventType.REPORT_UPDATED.value:
                    RunDB(entry.events_path).check_report_store()
                original = copy.deepcopy(entry.current_result())
            returned = callback(original, entry.run_dir, **options)
            revision: Any | None = None
            updated = returned
            if not isinstance(returned, EngineRunResult):
                inner = getattr(returned, "result", None)
                if not isinstance(inner, EngineRunResult):
                    raise EngineError("post-run operation returned an unsupported result")
                revision, updated = returned, inner
            if (
                updated.run_id != original.run_id
                or updated.objective != original.objective
                or updated.status != original.status
                or updated.stop_reason != original.stop_reason
                or updated.settlement != original.settlement
            ):
                raise EngineError("post-run operation changed run identity or lifecycle")
            snapshots = {s.snapshot_id: s for s in updated.evidence_snapshots}
            if any(snapshots.get(s.snapshot_id) != s for s in original.evidence_snapshots):
                raise EngineError("post-run operation removed or altered original evidence")
            data: dict[str, Any] = {
                "vulnerabilities_count": len(updated.vulnerabilities),
                "evidence_snapshots_count": len(updated.evidence_snapshots),
            }
            if revision is not None:
                data.update(_revision_event_summary(revision))
            with entry.lock:
                event = EngineEvent(
                    seq=entry.last_seq + 1,
                    ts=_utc_now_iso(),
                    run_id=run_id,
                    event=event_name,
                    data=redact_event_data(data),
                )
                entry.record_events(event)
                entry.exports.clear()
                entry.result = replace(updated, exports=())
                entry.vulnerabilities = updated.vulnerabilities
                entry.evidence_snapshots = updated.evidence_snapshots
                if revision is not None:
                    entry.last_report_revision = copy.deepcopy(revision)
                return RunOperationResult(
                    result=copy.deepcopy(entry.result),
                    revision=copy.deepcopy(revision),
                )

    def export_run(self, run_id: str, fmt: ExportFormat) -> ExportArtifact:
        """Retrieve a concrete report or invoke an injected RunExporter extension."""
        if self._read_only:
            raise EngineError("export file creation is disabled for an archive reader")
        if fmt in {ExportFormat.JSON, ExportFormat.MARKDOWN}:
            archive = self.archive(run_id)
            try:
                data = archive.report(run_id, fmt.value)
            except KeyError:
                pass
            else:
                # An explicitly requested file export is a disposable copy, never a read input.
                import tempfile

                suffix = ".json" if fmt is ExportFormat.JSON else ".md"
                with tempfile.NamedTemporaryFile(
                    dir=archive.path.parent, suffix=suffix, prefix="export-", delete=False
                ) as handle:
                    handle.write(data)
                return ExportArtifact(
                    format=fmt, path=handle.name, description="Public report copy"
                )
        entry = self._require(run_id)
        with entry.operation_lock, entry.lock:
            result = entry.current_result()
            if result is None or not entry.done_event.is_set():
                raise EngineError(f"run {run_id!r} has not finished")
            if fmt in {ExportFormat.JSON, ExportFormat.MARKDOWN} and fmt.value in result.reports:
                return ExportArtifact(
                    format=fmt,
                    path=result.reports[fmt.value],
                    description=f"Engine {fmt.value} report",
                )
            if self._exporter is not None and fmt in self._exporter.supported_formats():
                artifact = self._exporter.export(result, fmt, entry.run_dir)
                entry.exports.append(artifact)
                entry.result = replace(result, exports=tuple(entry.exports))
                return artifact
        raise NotImplementedError(
            f"Export format {fmt.value!r} requires a RunExporter extension implementation"
        )

    def shutdown(self, *, wait: bool = True) -> None:
        """Stop admitting runs, then wait for (or abandon) the executing ones.

        A paused run would never reach its end, so before waiting on the pool every paused or
        pause-requested run is cancelled (an operator paused it: shutdown must not resume
        scanning) and every pause gate is closed, so no run can park after this point.
        """
        with self._table_lock:
            self._closed = True
            entries = list(self._runs.values())
            pending = list(self._recovering.values())
        # A callback running on an owner cannot join its own pool or wait for its own
        # completion. Close admission now and leave joining to an outside caller.
        if any(entry.owner_ident == get_ident() for entry in entries + pending):
            wait = False
        for entry in entries:
            # Under the run lock pause_run is serialized with this check: a pause accepted
            # before it is cancelled here, and one arriving after sees `_closed` (and the
            # closed gate) and is refused, so no accepted pause is silently dropped.
            with entry.lock:
                if entry.lifecycle_status() in (
                    RunLifecycleStatus.PAUSE_REQUESTED, RunLifecycleStatus.PAUSED
                ):
                    with suppress(EngineError):
                        self.cancel_run(entry.run_id, reason="manager shutdown while paused")
                entry.pause_control.wake()
        self._pool.shutdown(wait=wait)
        if wait:
            for entry in entries + pending:
                entry.done_event.wait()
                with entry.lock:
                    if entry.checkpoint is not None:
                        # Only retry a scrub left pending by the writer's owner.
                        self._end_checkpoint(entry)

    def _finish_run(self, entry: _ManagedRun) -> None:
        """The owner releases the writer after its last write, before waking waiters."""
        try:
            self._end_checkpoint(entry)
        finally:
            try:
                if entry.run_lock is not None:
                    entry.run_lock.release()
            finally:
                entry.owner_ident = None
                entry.done_event.set()

    # ------------------------------------------------------------------ ENH-06 checkpoints
    def _no_store(self, entry: _ManagedRun, reason: NoStoreReason) -> None:
        with entry.lock:
            entry.no_store_reason = reason.value

    def _open_checkpoint(
        self, entry: _ManagedRun, engine: ExplorationEngine
    ) -> CheckpointWriter | None:
        """Create the run's private store and writer, or record why the run has none (4.1)."""
        support = getattr(engine, "checkpoint_support", None)
        if entry.objective.constraints.context_mode == CONTEXT_MODE_INTENT_LINEAGE:
            return self._no_store(entry, NoStoreReason.CONTEXT_MODE)
        if entry.recovery_binding is None:
            return self._no_store(entry, NoStoreReason.UNBOUND_SOURCE)
        if entry.run_lock is None:
            return self._no_store(entry, NoStoreReason.NO_WRITER_LOCK)
        if support is None or not _accepts_keyword(engine.run, "checkpoint"):
            return self._no_store(entry, NoStoreReason.ENGINE_UNSUPPORTED)
        if not platform_supported():
            return self._no_store(entry, NoStoreReason.PLATFORM_UNSUPPORTED)
        from base_harness import __version__
        from base_harness.settlement import VERSION as SETTLEMENT_VERSION

        from .recovery import criteria_digest

        try:
            pinned = PinnedRunDir(
                entry.run_dir.parent, entry.run_dir.name, create_private=True
            )
        except (PathUntrusted, PlatformUnsupported, OSError):
            return self._no_store(entry, NoStoreReason.PATH_UNTRUSTED)
        token = secrets.token_bytes(16)
        meta = {
            "run_id": entry.run_id,
            "writer_token": token,
            "effective_sha256": entry.recovery_binding,
            "spec_shape_sha256": spec_shape_digest(entry.objective),
            "criteria_sha256": criteria_digest(entry.objective),
            "capability_digest": getattr(engine, "_capability_digest", None) or "",
            "compat_json": compat_document(
                context_mode=entry.objective.constraints.context_mode,
                assurance_policy=getattr(engine, "assurance_policy", None),
                harness_version=__version__,
                evaluator_version=SETTLEMENT_VERSION,
                run_notes=entry.objective.run_notes,
            ),
        }
        try:
            store = CheckpointStore.create(pinned, meta)
        except (PathUntrusted, OSError, ValueError, sqlite3.Error):
            pinned.close()
            return self._no_store(entry, NoStoreReason.PATH_UNTRUSTED)
        writer = CheckpointWriter(
            entry.run_id, support, store=store, pinned=pinned, writer_token=token
        )
        with entry.lock:
            entry.checkpoint = writer
        return writer

    def _end_checkpoint(self, entry: _ManagedRun) -> None:
        """Close, scrub and release the writer; idempotent (retried at settlement and shutdown).

        A run that raised before its loop exit never reached call site 4; its settlement already
        makes it unrecoverable (row 4), so the store only has to go."""
        writer = entry.checkpoint
        if writer is None:
            return
        writer.close(CloseReason.LOOP_EXIT)
        writer.finish_close()
        if not writer.scrub_pending:
            writer.shutdown()
            with entry.lock:
                entry.checkpoint = None
            if writer.pinned is not None:
                writer.pinned.close()

    def bind_recovery(self, run_id: str, recovery_binding: str) -> None:
        """ENH-06: the effective-record digest the next `start_run(run_id=...)` binds, for an
        entry point that starts the run through a helper it does not own."""
        if not re.fullmatch(r"[0-9a-f]{64}", recovery_binding or ""):
            raise ValueError("recovery_binding must be a SHA-256 hex digest")
        with self._table_lock:
            self._pending_bindings[run_id] = recovery_binding

    def recovery_status(self, run_id: str) -> dict[str, Any]:
        """Closed-grammar recovery status of a live run (no value of the run)."""
        entry = self._require(run_id)
        with entry.lock:
            writer = entry.checkpoint
            status: dict[str, Any] = {
                "store": "none" if writer is None else "active",
                "reason": entry.no_store_reason,
                "recovered": entry.resume_plan is not None,
            }
        if writer is not None:
            status.update(writer.status())
        return status

    def _binding(self, run_id: str, spec: ObjectiveSpec, effective_sha256: str):
        from .checkpoint import Binding

        if self._describe_engine is None:
            return Binding(spec, effective_sha256, None, "", "describe_unavailable")
        try:
            compat, digest, error = self._describe_engine(spec)
        except Exception as exc:  # the description must be pure; any failure refuses
            return Binding(spec, effective_sha256, None, "", type(exc).__name__)
        return Binding(spec, effective_sha256, compat, digest, error)

    def _recovery_target(self, run_id: str, out_dir: Path | None) -> Path:
        if self._read_only:
            raise RecoveryRefused("cli_run_read_only")
        if not isinstance(run_id, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", run_id
        ):
            raise RecoveryRefused("path_untrusted", "run_id")
        with self._table_lock:
            if self._closed:
                raise EngineError("RunManager has been shut down")
            if self._id_taken(run_id):
                raise RecoveryRefused("run_active")
        return Path(out_dir).resolve() if out_dir is not None else self._out_dir

    def recovery_preflight(
        self, run_id: str, spec: ObjectiveSpec, effective_sha256: str, *,
        out_dir: Path | None = None,
    ) -> dict[str, Any]:
        """Rows 1 to 17 of 5.4 with no write: what `GET /runs/{id}/recovery` and `--check` show."""
        try:
            base_dir = self._recovery_target(run_id, out_dir)
            plan = _recovery.inspect_run(
                base_dir, run_id, self._binding(run_id, spec, effective_sha256)
            )
        except RecoveryRefused as exc:
            return {"recoverable": False, "code": exc.code}
        return _recovery.describe(plan)

    def recover_run(
        self,
        run_id: str,
        spec: ObjectiveSpec,
        effective_sha256: str,
        *,
        out_dir: Path | None = None,
        background: bool = False,
        after_run: Callable[[EngineRunResult, Path], None] | None = None,
    ) -> RunSnapshot:
        """Continue a crashed run from its last round commit (5.3). Raises RecoveryRefused with
        the code of the first failing row; nothing is written before the admission (step 7)."""
        base_dir = self._recovery_target(run_id, out_dir)
        pinned, lock = _recovery.open_run(base_dir, run_id)
        entry = None
        ready = Event()
        try:
            plan, before = _recovery.preflight(
                pinned, run_id, self._binding(run_id, spec, effective_sha256)
            )
            entry = _ManagedRun(
                run_id=run_id,
                objective=spec,
                run_dir=base_dir / run_id,
                cancel_token=CancellationToken(),
                pause_control=PauseControl(max_total_pause_s=self._max_total_pause_s),
            )
            entry.run_lock = lock
            entry.no_store_reason = NoStoreReason.RECOVERED.value
            if plan.start_paused:
                entry.pause_control.request_pause()
            with self._table_lock:
                if self._closed:
                    raise EngineError("RunManager has been shut down")
                if self._id_taken(run_id):
                    raise RecoveryRefused("run_active")
                entry.owner_ident = get_ident()
                self._recovering[run_id] = entry
                if background:
                    self._submit(entry, after_run, ready)
            # No archive write until the synchronous owner or a submitted task is secured.
            # Shutdown observes this reservation even during the SQLite transaction.
            try:
                self._admit(entry, pinned, plan, before)
            except Exception as exc:
                if entry.resume_plan is None:
                    raise
                # The recovery witness committed. Hand the failure to the same owner
                # for terminal publication instead of refusing a now-consumed run.
                entry.error = f"recovery admission failed after commit: {type(exc).__name__}"
            with self._table_lock:
                if self._closed:
                    if entry.pause_control.requested:
                        entry.cancel_token.cancel("manager shutdown while paused")
                    entry.pause_control.wake()
                entry.owner_ident = None
                self._runs[run_id] = entry
                del self._recovering[run_id]
        except BaseException:
            if entry is None:
                lock.release()
            else:
                with self._table_lock:
                    if self._recovering.get(run_id) is entry:
                        del self._recovering[run_id]
                self._finish_run(entry)
            raise
        finally:
            ready.set()
            pinned.close()
        if not background:
            self._execute_run(entry, after_run)
        return copy.deepcopy(entry.snapshot())

    def _admit(self, entry: _ManagedRun, pinned: PinnedRunDir, plan, before) -> None:
        """Step 7: (a) change check by file calls, (b) `run_recovered` in one archive
        transaction that compares the archive with the plan, (c) the store is removed."""
        from base_harness.run_checkpoint import JOURNAL_NAME, STORE_NAME, events_digest

        if _recovery.Signatures.read(pinned) != before:
            raise RecoveryRefused("checkpoint_changed")
        ts = _utc_now_iso()
        with publication(entry.events_path):
            db = active_connection(entry.events_path)
            rows = db.execute("SELECT seq, event FROM public_events ORDER BY seq").fetchall()
            max_seq = rows[-1][0] if rows else 0
            if max_seq != plan.archive_max_seq or events_digest(rows) != plan.events_sha256:
                raise RecoveryRefused("checkpoint_changed")
            seq = max_seq + 1
            admitted = replace(plan, archive_max_seq=seq)
            entry.record_events(EngineEvent(
                seq=seq, ts=ts, run_id=entry.run_id,
                event=EngineEventType.RUN_RECOVERED.value,
                data=plan.recovered_event(),
            ))
        entry.resume_plan = admitted
        for name in (STORE_NAME, JOURNAL_NAME):
            with suppress(OSError, PathUntrusted):
                pinned.unlink(name)

    def _require(self, run_id: str) -> _ManagedRun:
        with self._table_lock:
            entry = self._runs.get(run_id)
        if entry is None:
            raise EngineError(f"unknown run_id: {run_id}")
        return entry

    def _archive_location(self, run_id):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", run_id):
            raise EngineError("invalid run identifier")
        with self._table_lock:
            entry = self._runs.get(run_id)
            mounted = self._archives.get(run_id)
        path = mounted or (entry.run_dir if entry else self._out_dir / run_id) / NAME
        return path, entry is not None, mounted is not None

    def archive(self, run_id):
        path, live, _ = self._archive_location(run_id)
        if not path.is_file():
            raise EngineError(f"unknown run_id: {run_id}")
        return RunDB(path, live=live, standalone=self._read_only)

    def report_archive(self, run_id):
        """Locate the configured SQLite report and identify earlier file-only runs."""
        path, live, mounted = self._archive_location(run_id)
        return RunDB(path, live=live, standalone=self._read_only), not mounted

    def mount_archive(self, database: Path) -> str:
        """Mount a copied DB read-only by its own recorded ID, irrespective of filename."""
        archive = RunDB(database, standalone=self._read_only)
        run = archive.run_id()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", run):
            raise EngineError("invalid archived run identifier")
        with self._table_lock:
            if self._id_taken(run):
                raise EngineError("run already registered")
            self._archives[run] = archive.path.resolve()
        return run

    def _submit(self, entry: _ManagedRun, after_run, ready: Event | None = None) -> None:
        """Wait for registration, including when submit raises after queueing a work item."""
        def execute_registered():
            if ready is not None:
                ready.wait()
            with self._table_lock:
                if self._runs.get(entry.run_id) is not entry:
                    return
            self._execute_run(entry, after_run)

        entry.future = self._pool.submit(execute_registered)

    def _execute_run(
        self, entry: _ManagedRun, after_run: Callable[[EngineRunResult, Path], None] | None,
    ) -> None:
        entry.owner_ident = get_ident()
        try:
            entry.run_dir.mkdir(parents=True, exist_ok=True)
            with entry.lock:
                if entry.status is RunLifecycleStatus.QUEUED:
                    entry.status = (
                        RunLifecycleStatus.CANCEL_REQUESTED
                        if entry.cancel_token.is_cancelled()
                        else RunLifecycleStatus.RUNNING
                    )
                entry.started_at = _utc_now_iso()
                if entry.error:
                    raise EngineError(entry.error)

            deferred_finish = None

            def on_event(event: EngineEvent) -> None:
                nonlocal deferred_finish
                with entry.lock:
                    if event.event == EngineEventType.ENGINE_RUN_FINISHED.value:
                        if active_connection(entry.events_path) is None:
                            deferred_finish = event
                            return
                        ref = event.data.get("settlement") or {}
                        decision = entry.ledger.read(entry.run_id, ref.get("id"))
                        if decision is None:
                            if ref or entry.finished_event:
                                raise EngineError("published settlement is missing")
                            # Wait for the returned result: a finish event alone
                            # cannot establish which required work is unfinished.
                            deferred_finish = event
                            return
                        event = replace(
                            event,
                            data=redact_event_data(
                                {
                                    **event.data,
                                    "settlement": decision,
                                    "objective_outcome": decision["objective_outcome"],
                                    "status": decision["status"],
                                    "stop_reason": decision["stop_reason"],
                                }
                            ),
                        )
                    entry.record_events(event)

            def on_state(
                state: ExplorationState,
                vulns: tuple[VulnerabilityRecord, ...],
                snaps: tuple[EvidenceSnapshot, ...],
                active: tuple[str, ...],
            ) -> None:
                with entry.lock:
                    entry.state = state
                    entry.vulnerabilities = vulns
                    entry.evidence_snapshots = snaps
                    entry.active_intent_ids = active

            engine = self._factory(entry.objective, entry.run_dir)
            with entry.lock:
                entry.pause_supported = _accepts_keyword(engine.run, "pause_control")
                if not entry.pause_supported:
                    if entry.pause_control.requested:
                        raise EngineError("this engine cannot honor a pending pause")
                    entry.pause_control.wake()
                entry.assurance_policy = getattr(engine, "assurance_policy", None)
                setup = entry.engine_setup
                entry.engine_setup = None
            if setup is not None and not entry.cancel_token.is_cancelled():
                try:
                    setup(engine)
                except Exception as exc:
                    raise EngineError("private engine setup failed") from exc
            reports: Mapping[str, str] = {}
            events_path = str(entry.events_path)
            published = False

            def publish_result(result):
                nonlocal reports, events_path, published
                if self._on_run_complete is not None:
                    reports, custom = self._on_run_complete(result, entry.run_dir)
                    events_path = custom or events_path
                else:
                    self._publish_summary(entry, result)
                    reports = {"run_db": str(entry.events_path)}
                published = True

            pause_kwargs = (
                {"pause_control": entry.pause_control}
                if entry.pause_supported else {}
            )
            if entry.resume_plan is not None:
                if not _accepts_keyword(engine.run, "resume") or (
                    getattr(engine, "checkpoint_support", None) is None
                ):
                    raise EngineError("this engine cannot continue a recovered run")
                pause_kwargs["resume"] = entry.resume_plan
            elif (writer := self._open_checkpoint(entry, engine)) is not None:
                pause_kwargs["checkpoint"] = writer
            result = engine.run(
                entry.objective,
                run_id=entry.run_id,
                cancel_token=entry.cancel_token,
                **pause_kwargs,
                settlement_store=entry.ledger,
                publish_result=publish_result,
                on_event=on_event,
                on_state=on_state,
                permission_window=entry.permission_window,
            )
            entry.pause_control.wake()
            cancelled = entry.cancel_token._close_for_settlement()
            # A custom engine can return a legacy result without emitting the terminal event.
            if not published or deferred_finish is not None:
                with publication(entry.events_path):
                    decision = entry.ledger.read(entry.run_id)
                    if decision is None:
                        if published or result.settlement is not None:
                            raise EngineError("published settlement is missing")
                        audit_failure = (
                            result.stop_reason is EngineStopReason.MODEL_EXCHANGE_CAPTURE_FAILED
                        )
                        if cancelled and not audit_failure:
                            result = replace(
                                result, status=RunLifecycleStatus.CANCELLED,
                                stop_reason=EngineStopReason.CANCELLED,
                                error=entry.cancel_token.reason,
                                planner_failure=None,
                            )
                            conn = active_connection(entry.events_path)
                            if not conn.execute(
                                "SELECT 1 FROM public_events WHERE event=? LIMIT 1",
                                (EngineEventType.CANCEL_REQUESTED.value,),
                            ).fetchone():
                                on_event(EngineEvent(
                                    run_id=entry.run_id, seq=entry.last_seq + 1, ts=_utc_now_iso(),
                                    event=EngineEventType.CANCEL_REQUESTED.value,
                                    data=redact_event_data({"reason": result.error}),
                                ))
                            if deferred_finish is not None:
                                data = dict(deferred_finish.data)
                                data.pop("planner_failure", None)
                                deferred_finish = replace(
                                    deferred_finish, seq=entry.last_seq + 1,
                                    data={**data, "error": result.error},
                                )
                        unfinished = {
                            w.intent_id for w in result.incomplete_work
                            if w.reason == "required_work_unfinished"
                        }
                        unfinished.update(unconfirmed_required_work(
                            entry.objective, result.worker_artifacts, result.incomplete_work
                        ))
                        decision = entry.ledger.settle(
                            entry.run_id, result.status.value, result.stop_reason.value,
                            unfinished=sorted(unfinished),
                        )
                    result = replace(result, settlement=decision)
                    if not published:
                        publish_result(result)
                    on_event(
                        deferred_finish
                        or EngineEvent(
                            run_id=entry.run_id,
                            seq=entry.last_seq + 1,
                            ts=_utc_now_iso(),
                            event=EngineEventType.ENGINE_RUN_FINISHED.value,
                            data={
                                "status": result.status.value,
                                "stop_reason": result.stop_reason.value,
                            },
                        )
                    )

            final_result = replace(
                result,
                events_path=events_path,
                reports=dict(reports),
                exports=tuple(entry.exports),
            )
            with entry.lock:
                entry.state = final_result.state
                entry.vulnerabilities = final_result.vulnerabilities
                entry.evidence_snapshots = final_result.evidence_snapshots
                entry.active_intent_ids = ()
                entry.status = final_result.status
                entry.stop_reason = final_result.stop_reason
                entry.started_at = final_result.started_at or entry.started_at
                entry.ended_at = final_result.ended_at or _utc_now_iso()
                entry.error = final_result.error
                entry.result = final_result
        except Exception as exc:
            entry.pause_control.wake()
            entry.cancel_token._close_for_settlement()
            entry.permission_window.close()
            ended = _utc_now_iso()
            stop_reason = (
                EngineStopReason.PLANNER_ERROR
                if isinstance(exc, PlanningError)
                else EngineStopReason.PLANNER_ABORTED
            )
            with _failure_publication(entry):
                decision = entry.ledger.read(entry.run_id)
                if decision is None:
                    if entry.finished_event or RunDB(entry.events_path).history(entry.run_id):
                        raise EngineError("published settlement is missing") from exc
                    decision = entry.ledger.settle(entry.run_id, "failed", stop_reason.value)
                status = RunLifecycleStatus(decision["status"])
                stop_reason = EngineStopReason(decision["stop_reason"])
                seq = entry.last_seq + 1
                err_event = EngineEvent(
                    seq=seq,
                    ts=ended,
                    run_id=entry.run_id,
                    event=EngineEventType.ENGINE_RUN_FINISHED.value,
                    data=redact_event_data(
                        {
                            "status": status.value,
                            "stop_reason": stop_reason.value,
                            "objective_outcome": decision["objective_outcome"],
                            "settlement": decision,
                            "error": str(exc),
                        }
                    ),
                )
                if not entry.finished_event:
                    entry.record_events(err_event)
                entry.status = status
                entry.stop_reason = stop_reason
                entry.ended_at = ended
                entry.error = str(redact_event_data(str(exc) or type(exc).__name__))
                entry.active_intent_ids = ()
                entry.result = EngineRunResult(
                    run_id=entry.run_id,
                    objective=entry.objective,
                    status=status,
                    settlement=decision,
                    stop_reason=stop_reason,
                    state=entry.state,
                    vulnerabilities=entry.vulnerabilities,
                    evidence_snapshots=entry.evidence_snapshots,
                    events_path=str(entry.events_path) if entry.events_path.exists() else "",
                    started_at=entry.started_at,
                    ended_at=ended,
                    error=entry.error,
                    assurance_policy=entry.assurance_policy,
                )
                self._publish_summary(entry, entry.result)
        finally:
            with entry.lock:
                entry.engine_setup = None
            try:
                if self._on_run_cleanup is not None:
                    self._on_run_cleanup(entry.run_dir)
            except Exception as exc:
                with entry.lock:
                    entry.error = str(redact_event_data(str(exc)))
                    if entry.result is not None:
                        entry.result = replace(
                            entry.result,
                            status=entry.status,
                            error=entry.error,
                        )
            else:
                # Publication has committed and the run's writers have closed. Keep revisions
                # and exports behind done_event until the detached reader finishes.
                if after_run is not None and entry.result is not None:
                    try:
                        after_run(entry.result, entry.run_dir)
                    except Exception as exc:
                        logging.getLogger(__name__).warning(
                            "Post-run callback failed (%s)", type(exc).__name__
                        )
            finally:
                self._finish_run(entry)
