"""In-memory state and snapshot projection for a managed run."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Event, RLock
from typing import Any

from base_harness.errors import EngineError
from base_harness.redaction import sanitize_output
from base_harness.run_db import NAME, RunDB
from base_harness.settlement import SettlementStore
from base_harness.types import (
    EngineEventType,
    EngineRunResult,
    EngineStopReason,
    EvidenceSnapshot,
    ExplorationState,
    ExportArtifact,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunSnapshot,
    VulnerabilityRecord,
    to_jsonable,
)

from .runtime import (
    CancellationToken,
    ExplorationEngine,
    PauseControl,
    PermissionWindow,
)


@dataclass
class _ManagedRun:
    run_id: str
    objective: ObjectiveSpec
    run_dir: Path
    cancel_token: CancellationToken
    permission_window: PermissionWindow = field(init=False)
    pause_control: PauseControl = field(default_factory=PauseControl)
    done_event: Event = field(default_factory=Event)
    lock: RLock = field(default_factory=RLock)
    operation_lock: RLock = field(default_factory=RLock)
    status: RunLifecycleStatus = RunLifecycleStatus.QUEUED
    stop_reason: EngineStopReason | None = None
    state: ExplorationState = field(init=False)
    vulnerabilities: tuple[VulnerabilityRecord, ...] = ()
    evidence_snapshots: tuple[EvidenceSnapshot, ...] = ()
    active_intent_ids: tuple[str, ...] = ()
    last_seq: int = 0
    finished_event: bool = False
    events_path: Path = field(init=False)
    result: EngineRunResult | None = None
    last_report_revision: Any | None = None
    exports: list[ExportArtifact] = field(default_factory=list)
    started_at: str = ""
    ended_at: str = ""
    error: str = ""
    future: Future[None] | None = None
    owner_ident: int | None = None
    pause_supported: bool | None = None  # Unknown until the factory returns.
    engine_setup: Callable[[ExplorationEngine], None] | None = field(default=None, repr=False)
    # Frozen assurance policy of the engine built for this run (None before it is built and
    # for a legacy engine). Kept so a terminal summary still says the run is tier-aware.
    assurance_policy: Any | None = None
    # ENH-06: the run's writer lock (run_lock.RunLock), the digest of the effective record the
    # entry point bound, the checkpoint writer, a recovery plan, and why a run has no store.
    run_lock: Any | None = field(default=None, repr=False)
    recovery_binding: str | None = None
    checkpoint: Any | None = field(default=None, repr=False)
    resume_plan: Any | None = field(default=None, repr=False)
    no_store_reason: str = ""

    def __post_init__(self) -> None:
        self.state = ExplorationState(run_id=self.run_id)
        self.events_path = self.run_dir / NAME
        self.permission_window = PermissionWindow(self.run_dir / ".permission-review.jsonl")

    def lifecycle_status(self) -> RunLifecycleStatus:
        """`status` with the pause sub-state projected onto an active (queued/running) run."""
        with self.lock:
            status = self.status
            if status not in (RunLifecycleStatus.QUEUED, RunLifecycleStatus.RUNNING):
                return status
            pause = self.pause_control.state
            if pause == "paused":
                return RunLifecycleStatus.PAUSED
            if pause == "pause_requested":
                return RunLifecycleStatus.PAUSE_REQUESTED
            return status

    def snapshot(self) -> RunSnapshot:
        with self.lock:
            scheduled = sum(len(d.intents) for d in self.state.decisions)
            result = self.current_result()
            return RunSnapshot(
                run_id=self.run_id,
                objective=self.objective,
                status=self.lifecycle_status(),
                paused_seconds=round(self.pause_control.paused_seconds, 3),
                stop_reason=self.stop_reason,
                objective_outcome=result.objective_outcome if result else None,
                settlement=result.settlement if result else None,
                round_index=self.state.round_index,
                steps_used=self.state.steps_used,
                tool_calls_used=self.state.tool_calls_used,
                planner_steps_used=self.state.planner_steps_used,
                planner_tool_calls_used=self.state.planner_tool_calls_used,
                intents_scheduled=scheduled,
                intents_completed=self.state.intents_executed,
                active_intent_ids=self.active_intent_ids,
                findings_count=len(self.state.findings),
                vulnerabilities_count=len(self.vulnerabilities),
                evidence_snapshots_count=len(self.evidence_snapshots),
                last_event_seq=self.last_seq,
                started_at=self.started_at,
                ended_at=self.ended_at,
                error=self.error,
                out_dir=str(self.run_dir),
            )

    @property
    def ledger(self) -> SettlementStore:
        return SettlementStore(self.run_dir / NAME)

    def record_events(self, *events):
        RunDB(self.events_path).append_events([sanitize_output(to_jsonable(e)) for e in events])
        self.last_seq = events[-1].seq
        self.finished_event |= any(
            e.event == EngineEventType.ENGINE_RUN_FINISHED.value for e in events
        )

    def current_result(self) -> EngineRunResult | None:
        result = self.result
        if result is not None and result.settlement is not None:
            decision = self.ledger.read(self.run_id)
            if not decision:
                raise EngineError("published settlement is missing")
            if decision["id"] != result.settlement["id"]:
                return replace(result, settlement=decision, exports=())
        return result
