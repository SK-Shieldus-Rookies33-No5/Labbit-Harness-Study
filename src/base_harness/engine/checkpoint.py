"""Checkpoint participants, the recovery plan and the validator of a recovery (ENH-06, 4 and 5.4).

A participant exports its state as class K scalars and named collections of items, and restores
it from the store. The accumulator participant reads and replaces the collections of
`_RunAccumulator` from outside; this module does not edit `engine/run_state.py` (J-2).

The validator works on read-only snapshots only. It returns a `ResumePlan` or raises
`RecoveryRefused` with the code of the first failing row of the refusal matrix (5.4). Rows 1 to 3a
and 18 belong to the entry point and the manager, which own authorization, the lock and the
admission.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from _thread import LockType
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from base_harness import types
from base_harness.deadline import Deadline
from base_harness.discovery_release import export_release_checkpoint, restore_release_checkpoint
from base_harness.run_checkpoint import (
    FORMAT_VERSION,
    PROOF_RECORD,
    USER_VERSION,
    CheckpointCorrupt,
    CheckpointSupport,
    CheckpointWriter,
    CloseReason,
    ParticipantState,
    QuiescenceError,
    canonical,
    decode,
    encode,
    events_digest,
    generation_row_digest,
    items_digest,
    sha256_hex,
)
from base_harness.types import (
    CONTEXT_MODE_PI_COMPACTION,
    LEDGER_PROJECTION_DEFAULT,
    PLANNER_PROMPT_MODE_DEFAULT,
    EngineEventType,
    IncompleteWork,
    IntentTask,
    ObjectiveSpec,
    PlannerDecision,
    RunLifecycleStatus,
    SynthesisStatus,
    to_jsonable,
)

from .pause import PauseControl
from .permissions import CancellationToken
from .round_state import RoundLoopState
from .run_state import _RunAccumulator

ACCUMULATOR = "accumulator"
LOOP = "loop"
PAUSE = "pause"
AUTH_BUDGET = "auth_budget"
PARTICIPANT_VERSIONS: Mapping[str, int] = {ACCUMULATOR: 1, LOOP: 1, PAUSE: 1, AUTH_BUDGET: 1}
# Iter53: participants only some runs export. `pi_transcript` is the planner conversation of a
# context_mode="pi_compaction" run; a store without it (written before it existed, or before
# the run's first planner round) restores the run with a fresh conversation.
PI_TRANSCRIPT = "pi_transcript"
OPTIONAL_PARTICIPANT_VERSIONS: Mapping[str, int] = {PI_TRANSCRIPT: 1}
# Iter54: the shared worker notes of a `run_notes: true` run (`base_harness.run_notes`). Kept
# apart from OPTIONAL_PARTICIPANT_VERSIONS so a pi_compaction run's compatibility document
# keeps its bytes; only a run_notes run names it.
RUN_NOTES = "run_notes"
RUN_NOTES_PARTICIPANT_VERSIONS: Mapping[str, int] = {RUN_NOTES: 1}

# Fixed detail of the IncompleteWork entries a recovery records (no value of the run).
INTERRUPTED_DETAIL = (
    "process terminated while this work was in flight; its effect on the target is possible; "
    "auth contexts were reset by the recovery"
)
RESULT_LOST_DETAIL = (
    "the archive records completion, but the result was not checkpointed; auth contexts were "
    "reset by the recovery"
)


class RecoveryRefused(Exception):
    """A row of the refusal matrix (5.4). `code` is a logged string; `detail` names no value."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------- census tables
# State class of every attribute `_RunAccumulator.__init__` assigns (2.1). C: written; R:
# rebuilt; Z: at its default at a commit; D: derived from the spec or configuration; bind: must
# equal the archive identity. AT-17 fails on an attribute without a row.
ACCUMULATOR_CLASSES: Mapping[str, str] = {
    "run_id": "bind",
    "assurance_policy": "D",
    "public_findings": "C",
    "_public_worker_findings": "C",
    "_xss_evidence_progress_only": "D",
    "round_index": "C",
    "steps_used": "C",
    "tool_calls_used": "C",
    "planner_steps_used": "C",
    "planner_tool_calls_used": "C",
    "token_usage": "C",
    "intents_executed": "C",
    "reserved_intents": "Z",
    "reserved_steps": "Z",
    "reserved_tool_calls": "Z",
    "no_progress_rounds": "C",
    "last_no_progress_candidates": "C",
    "decisions": "C",
    "summaries": "C",
    "assets": "C",
    "nodes": "C",
    "edges": "C",
    "activity": "C",
    "findings": "C",
    "vulnerabilities": "C",
    "snapshots": "C",
    "worker_artifacts": "C",
    "skipped_intent_ids": "C",
    "active_intent_ids": "Z",
    "incomplete_work": "C",
    "final_synthesis": "Z",
    "synthesis_status": "Z",
    "assessed_outcome": "Z",
    "abandoned_intents": "C",
    "late_results_discarded": "C",
    "late_events_dropped": "C",
    "lineage_journal": "Z",
    "supersession": "R",
    "_verifier_subjects": "C",
    "_seen_assets": "C",
    "input_candidates": "C",
    "_seen_input_candidate_ids": "C",
    "_seen_discovery_ids": "C",
    "candidate_assessments": "C",
    "bola_candidates": "C",
    "_seen_bola_candidate_ids": "C",
    "e2e_observations": "C",
    "_seen_e2e_keys": "C",
    "_seen_nodes": "C",
    "_seen_edges": "C",
    "_seen_text_signatures": "C",
    "_seen_tool_observations": "C",
    "_seen_transactions": "C",
    "_seen_finding_signatures": "C",
    # Iter43 slice C (J-6): withdrawals C, the rest Z/D/R through its functions.
    "release": "C",
}

# Every name `ExplorationEngine.run` assigns at its top level before the round loop (2.2). "-"
# marks a name that is not run state (a lock, a callable, a configuration value). AT-17 fails on
# a name without a row.
# RoundLoopState fields and the runner's setup bindings share this census. The event and
# pause controllers own their internal locks and bookkeeping.
LOOP_CLASSES: Mapping[str, str] = {
    "objective_spec": "D",
    "run_profile_ids": "D",
    "lineage_mode": "D",
    "effective_run_id": "bind",
    "token": "-",
    "started_at": "C",
    "state": "-",
    "acc": "-",
    "events": "-",
    "emit": "-",
    "notify_state": "-",
    "lineage_store": "Z",
    "lineage_ops": "-",
    "lineage_host": "-",
    "lineage_origins": "D",
    "lineage_round_input": "Z",
    "lineage_handoff": "Z",
    "rejected_only_decisions": "C",
    "constraints": "D",
    "assessment_steps": "D",
    "work_step_limit": "D",
    "run_seconds": "D",
    "reserve_s": "D",
    "work_deadline": "C",
    "final_status": "Z",
    "final_reason": "Z",
    "planner_terminal_outcome": "Z",
    "final_error": "Z",
    "rounds_started": "C",
    "planner_failure": "Z",
    "cancel_emitted": "Z",
    "permission_round_handled": "C",
    "xss_replans": "C",
    "unavailable_xss_decisions": "C",
    "refused_retry_decisions": "C",
    "sweep_latched": "C",
    "sweep_rounds_total": "C",
    "sweep_rounds_left": "C",
    "sweep_open": "C",
    "sweep_held_outcome": "C",
    "planner_limits": "D",
    "intent_caps": "D",
    "planner_takes_sweep": "D",
    "planner_catalog": "D",
    "available_tools": "D",
    "bola_replans": "C",
    "blocked_bola_decisions": "C",
    "last_bola_pending": "C",
    "coverage_scope": "D",
    "sqli_declared_scope": "D",
    "pause": "-",
    "consecutive_planner_errors": "C",
    "rounds": "R",
    # ENH-06's own names: the writer wiring, the work budget a commit measures elapsed time
    # against, the first round a recovered run plans, and the round commit adapter.
    "checkpoint_support": "-",
    "work_budget_s": "D",
    "first_round": "R",
    "round_checkpoint": "-",
    # The scratch directory of a run without a settlement store (it returns before the loop).
    "directory": "-",
    # Iter53: the planner's pi_compaction conversation is its own participant (`pi_transcript`);
    # these are its export and restore callables.
    "pi_export": "-",
    "planner_reset": "-",
    "planner_export": "-",
    "planner_restore": "-",
    # Iter54: the worker's run notes store is its own participant (`run_notes`); these are the
    # store and its export callable.
    "notes_store": "-",
    "notes_export": "-",
}

# Loop scalars (class K) and loop collections (class A text) of the `loop` participant.
LOOP_SCALARS = (
    "started_at", "rejected_only_decisions", "rounds_started", "permission_round_handled",
    "consecutive_planner_errors", "work_elapsed_s", "xss_replans", "unavailable_xss_decisions",
    "refused_retry_decisions", "bola_replans", "blocked_bola_decisions", "sweep_latched",
    "sweep_rounds_total", "sweep_rounds_left", "sweep_open",
)
LOOP_TEXTS = ("sweep_held_outcome", "last_bola_pending")

# Tail classification (4.3): every EngineEventType member has a row. AT-17 fails otherwise.
PLANNING = "planning"
INTENT = "intent"
COMPLETION = "completion"
PAUSE_EVENT = "pause"
RELEASE = "release"
LATE = "late"
TAIL_TABLE: Mapping[str, str] = {
    EngineEventType.PLANNER_ROUND_STARTED.value: PLANNING,
    EngineEventType.PLANNER_TOOL_CALL.value: PLANNING,
    EngineEventType.PLANNER_TOOL_RESULT.value: PLANNING,
    EngineEventType.PLANNER_DECISION.value: PLANNING,
    EngineEventType.PLANNER_DECISION_ADJUSTED.value: PLANNING,
    EngineEventType.PLANNER_ROUND_TIMEOUT.value: PLANNING,
    EngineEventType.PLANNER_ROUND_RETRY.value: PLANNING,
    EngineEventType.PERMISSION_DECISION.value: PLANNING,
    EngineEventType.INTENT_SKIPPED.value: PLANNING,
    EngineEventType.INTENT_SCHEDULED.value: INTENT,
    EngineEventType.INTENT_STARTED.value: INTENT,
    EngineEventType.WORKER_EVENT.value: INTENT,
    EngineEventType.INTENT_COMPLETED.value: COMPLETION,
    EngineEventType.RUN_PAUSED.value: PAUSE_EVENT,
    EngineEventType.RUN_RESUMED.value: PAUSE_EVENT,
    EngineEventType.DISCOVERY_RELEASE_CHANGED.value: RELEASE,
    # Diagnostic only; a recovered run is marked incomplete again (`resumed`).
    EngineEventType.SECRET_COVERAGE_FIRST_GAP.value: RELEASE,
    EngineEventType.LATE_RESULT_DISCARDED.value: LATE,
    EngineEventType.VULNERABILITY_RECORDED.value: "refuse:tail_state_published",
    EngineEventType.FINAL_REVIEW_SWEEP_STARTED.value: "refuse:tail_state_published",
    EngineEventType.FINAL_REVIEW_SWEEP_FINISHED.value: "refuse:tail_state_published",
    EngineEventType.REPORT_UPDATED.value: "refuse:tail_state_published",
    EngineEventType.REVALIDATION_COMPLETED.value: "refuse:tail_state_published",
    EngineEventType.FINAL_SYNTHESIS.value: "refuse:finalization_started",
    EngineEventType.CHECKPOINT_CLOSED.value: "refuse:checkpoint_closed",
    EngineEventType.CANCEL_REQUESTED.value: "refuse:cancel_pending",
    EngineEventType.ENGINE_RUN_FINISHED.value: "refuse:run_settled",
    EngineEventType.RUN_RECOVERED.value: "refuse:recovery_limit_reached",
    EngineEventType.ENGINE_RUN_STARTED.value: "refuse:tail_unclassified",
}


# --------------------------------------------------------------------------- export
def _sorted_set(values: Any) -> list[Any]:
    return sorted(values, key=lambda v: canonical(encode(v, "A", [])))


_ACC_SCALARS = (
    "round_index", "steps_used", "tool_calls_used", "planner_steps_used",
    "planner_tool_calls_used", "intents_executed", "no_progress_rounds", "abandoned_intents",
    "late_results_discarded", "late_events_dropped",
)
_ACC_LISTS = (
    "decisions", "summaries", "assets", "edges", "activity", "public_findings", "findings",
    "vulnerabilities", "snapshots", "skipped_intent_ids", "incomplete_work", "input_candidates",
    "candidate_assessments", "bola_candidates", "e2e_observations",
)
_ACC_DICTS = ("worker_artifacts", "_verifier_subjects", "_public_worker_findings")
_ACC_SETS = (
    "_seen_assets", "_seen_input_candidate_ids", "_seen_discovery_ids",
    "_seen_bola_candidate_ids", "_seen_e2e_keys", "_seen_nodes", "_seen_edges",
    "_seen_text_signatures", "_seen_tool_observations", "_seen_transactions",
    "_seen_finding_signatures",
)


def _token_usage_counts(acc: Any) -> dict[str, dict[str, int]]:
    ledger = acc.token_usage
    with ledger._lock:
        return {role: dict(counts) for role, counts in ledger._counts.items()}


def export_accumulator(acc: Any) -> ParticipantState:
    """Export `_RunAccumulator`; raises QuiescenceError when a class Z field is not at its
    default, and ContractViolation-free values only reach the codec."""
    if acc.reserved_intents or acc.reserved_steps or acc.reserved_tool_calls:
        raise QuiescenceError(CloseReason.STATE_NOT_QUIESCENT, "reservation")
    if acc.active_intent_ids:
        raise QuiescenceError(CloseReason.STATE_NOT_QUIESCENT, "active intents")
    if (
        acc.final_synthesis or acc.synthesis_status is not SynthesisStatus.NOT_ATTEMPTED
        or acc.assessed_outcome is not None or acc.lineage_journal is not None
    ):
        raise QuiescenceError(CloseReason.STATE_NOT_QUIESCENT, "finalization state")
    release_withdrawals = _export_release(acc)
    nodes = list(acc.nodes)
    if not nodes or nodes[0].kind != "objective" or nodes[0].node_id != f"objective:{acc.run_id}":
        raise QuiescenceError(CloseReason.CONTRACT_VIOLATION, "objective node")
    if any(node.kind == "objective" for node in nodes[1:]):
        raise QuiescenceError(CloseReason.CONTRACT_VIOLATION, "second objective node")
    collections: dict[str, list[Any]] = {name: list(getattr(acc, name)) for name in _ACC_LISTS}
    collections["nodes"] = nodes[1:]  # the objective node carries the resolved objective (X)
    for name in _ACC_DICTS:
        collections[name] = [[key, value] for key, value in getattr(acc, name).items()]
    for name in _ACC_SETS:
        collections[name] = _sorted_set(getattr(acc, name))
    collections["last_no_progress_candidates"] = [acc.last_no_progress_candidates]
    scalars: dict[str, Any] = {name: int(getattr(acc, name)) for name in _ACC_SCALARS}
    scalars["token_usage"] = _token_usage_counts(acc)
    scalars["release_withdrawals"] = release_withdrawals
    return ParticipantState(PARTICIPANT_VERSIONS[ACCUMULATOR], scalars, collections)


def _export_release(acc: Any) -> int:
    checkpoint = export_release_checkpoint(acc)
    if not checkpoint.quiescent:
        reason = CloseReason(checkpoint.reason or CloseReason.WITHHELD_STATE.value)
        raise QuiescenceError(reason, "release state")
    return int(checkpoint.withdrawals)


def export_loop(values: Mapping[str, Any]) -> ParticipantState:
    scalars = {name: values[name] for name in LOOP_SCALARS}
    collections = {name: [values[name]] for name in LOOP_TEXTS}
    return ParticipantState(PARTICIPANT_VERSIONS[LOOP], scalars, collections)


def export_pause(total_paused_s: float) -> ParticipantState:
    return ParticipantState(PARTICIPANT_VERSIONS[PAUSE], {"total_paused_s": float(total_paused_s)})


def export_auth_budget(login_floor: int) -> ParticipantState:
    return ParticipantState(PARTICIPANT_VERSIONS[AUTH_BUDGET], {"login_floor": int(login_floor)})


def export_pi_transcript(data: Mapping[str, Any]) -> ParticipantState:
    """A pi_compaction conversation (`PiTranscriptState.to_dict`): one item per message, so
    no item nears the 1 MiB item cap, and the rest of the state as one item."""
    entries = list(data.get("entries", ()))
    rest = {key: value for key, value in data.items() if key != "entries"}
    scalars = {
        "compaction_count": int(data.get("compaction_count", 0)),
        "entry_count": len(entries),
    }
    return ParticipantState(
        OPTIONAL_PARTICIPANT_VERSIONS[PI_TRANSCRIPT], scalars,
        {"entries": entries, "state": [rest]},
    )


def pi_transcript_data(stored: RestoredParticipant) -> dict[str, Any]:
    """The `PiTranscriptState.to_dict` form of a restored `pi_transcript` participant."""
    (rest,) = stored.collections.get("state", [None])
    if not isinstance(rest, Mapping):
        raise RecoveryRefused("checkpoint_corrupt", "pi_transcript")
    entries = list(stored.collections.get("entries", []))
    if len(entries) != stored.scalars.get("entry_count"):
        raise RecoveryRefused("checkpoint_corrupt", "pi_transcript")
    return {**rest, "entries": entries}


def export_run_notes(data: Mapping[str, Any]) -> ParticipantState:
    """A run notes store (`RunNotesStore.to_dict`): one item per note."""
    notes = list(data.get("notes", ()))
    return ParticipantState(
        RUN_NOTES_PARTICIPANT_VERSIONS[RUN_NOTES],
        {"note_count": len(notes), "store_version": int(data.get("version", 0)),
         "last_note_number": data.get("last_note_number", 0)},
        {"notes": notes},
    )


def run_notes_data(stored: RestoredParticipant) -> dict[str, Any]:
    """The `RunNotesStore.to_dict` form of a restored `run_notes` participant."""
    notes = list(stored.collections.get("notes", []))
    if len(notes) != stored.scalars.get("note_count"):
        raise RecoveryRefused("checkpoint_corrupt", "run_notes")
    return {
        "version": stored.scalars.get("store_version"), "notes": notes,
        "last_note_number": stored.scalars.get("last_note_number", 0),
    }


def check_loop_quiescent(values: Mapping[str, Any]) -> None:
    """Class Z loop state at a commit: no settlement decision taken yet, no lineage."""
    from base_harness.types import EngineStopReason

    if (
        values["final_status"] is not RunLifecycleStatus.COMPLETED
        or values["final_reason"] is not EngineStopReason.MAX_ROUNDS
        or values["final_error"] or values["planner_terminal_outcome"] is not None
        or values["planner_failure"] is not None or values["cancel_emitted"]
        or values["lineage_round_input"] is not None or values["lineage_handoff"] is not None
    ):
        raise QuiescenceError(CloseReason.STATE_NOT_QUIESCENT, "loop state")


class RoundCheckpoint:
    """Checkpoint calls at round boundaries, sharing the emitter's event lock."""

    def __init__(
        self,
        writer: CheckpointWriter,
        *,
        support: CheckpointSupport | None,
        acc: _RunAccumulator,
        state: RoundLoopState,
        event_lock: LockType,
        token: CancellationToken,
        pause_control: PauseControl | None,
        work_deadline: Deadline,
        work_budget_s: float | None,
        first_round: int,
        pi_export: Callable[[], Mapping[str, Any] | None] | None = None,
        notes_export: Callable[[], Mapping[str, Any]] | None = None,
    ) -> None:
        # Iter54: the run notes store of a run_notes run (None otherwise: no participant).
        self._notes_export = notes_export
        # Iter53: the planner's pi_compaction conversation of this run (None for every other
        # mode, which exports exactly the participants it did before).
        self._pi_export = pi_export
        self._writer = writer
        self._support = support
        self._acc = acc
        self._state = state
        self._event_lock = event_lock
        self._token = token
        self._pause_control = pause_control
        self._work_deadline = work_deadline
        self._work_budget_s = work_budget_s
        self._first_round = first_round

    def export(self) -> dict[str, ParticipantState]:
        """Every participant at a round commit (2.1, 2.2); raises on class Z state."""
        state = self._state
        remaining = self._work_deadline.remaining()
        values = {
            "started_at": state.started_at,
            "rejected_only_decisions": state.rejected_only_decisions,
            "rounds_started": state.rounds_started,
            "permission_round_handled": state.permission_round_handled,
            "consecutive_planner_errors": state.consecutive_planner_errors,
            "work_elapsed_s": (
                0.0 if self._work_budget_s is None or remaining is None
                else max(0.0, self._work_budget_s - remaining)
            ),
            "xss_replans": state.xss_replans,
            "unavailable_xss_decisions": state.unavailable_xss_decisions,
            "refused_retry_decisions": state.refused_retry_decisions,
            "bola_replans": state.bola_replans,
            "blocked_bola_decisions": state.blocked_bola_decisions,
            "sweep_latched": state.sweep_latched,
            "sweep_rounds_total": state.sweep_rounds_total,
            "sweep_rounds_left": state.sweep_rounds_left,
            "sweep_open": state.sweep_open,
            "sweep_held_outcome": state.sweep_held_outcome,
            "last_bola_pending": state.last_bola_pending,
            "final_status": state.final_status,
            "final_reason": state.final_reason,
            "final_error": state.final_error,
            "planner_terminal_outcome": state.planner_terminal_outcome,
            "planner_failure": state.planner_failure,
            "cancel_emitted": state.cancel_emitted,
            "lineage_round_input": state.lineage_round_input,
            "lineage_handoff": state.lineage_handoff,
        }
        check_loop_quiescent(values)
        participants = {
            ACCUMULATOR: export_accumulator(self._acc),
            LOOP: export_loop(values),
            PAUSE: export_pause(
                self._pause_control.total_paused_seconds if self._pause_control is not None else 0.0
            ),
            AUTH_BUDGET: export_auth_budget(
                self._support.login_floor() if self._support is not None else 0
            ),
        }
        if self._pi_export is not None:
            data = self._pi_export()
            if data is not None:
                # The planner has not yet observed the engine's adjustments to its pending
                # decision. Bind the transcript to the same history as the accumulator.
                participants[PI_TRANSCRIPT] = export_pi_transcript({
                    **data, "engine_history_sha256": sha256_hex(canonical(
                        to_jsonable(self._acc.decisions)
                    )),
                })
        if self._notes_export is not None:
            participants[RUN_NOTES] = export_run_notes(self._notes_export())
        return participants

    def _boundary(self) -> None:
        """After a commit site or dispatch record, with no lock held (3.5, Locks rule 1)."""
        cancel_reason = self._writer.boundary()
        if cancel_reason is not None:
            self._token.cancel(cancel_reason)

    def commit(self, round_index: int) -> None:
        """Call site 1 and 2 of 3.5: commit the previous iteration (J-3)."""
        self._acc.refresh_release()  # H6, before event_lock: a refresh may emit
        with self._event_lock:
            self._writer.commit_round(
                round_index - 1, self.export, first=round_index == self._first_round
            )
        self._boundary()

    def record_dispatch(self, round_index: int, intents: tuple[IntentTask, ...]) -> bool:
        """Call site 3: a dispatch generation before the first intent_scheduled."""
        latest = self._acc.decisions[-1] if self._acc.decisions else None
        decision = latest if latest is not None and latest.round_index == round_index else None
        with self._event_lock:
            self._writer.record_dispatch(round_index, intents, decision)
        self._boundary()
        return not self._token.is_cancelled()


# --------------------------------------------------------------------------- restore
@dataclass(frozen=True)
class RestoredParticipant:
    version: int
    scalars: Mapping[str, Any]
    collections: Mapping[str, list[Any]]


def restore_round_loop(state: RoundLoopState, stored: RestoredParticipant) -> None:
    """Restore the saved round values. The runner rebuilds the work deadline."""
    loop_state = stored.scalars
    state.rejected_only_decisions = int(loop_state["rejected_only_decisions"])
    state.rounds_started = int(loop_state["rounds_started"])
    state.permission_round_handled = bool(loop_state["permission_round_handled"])
    state.consecutive_planner_errors = int(loop_state["consecutive_planner_errors"])
    state.xss_replans = int(loop_state["xss_replans"])
    state.unavailable_xss_decisions = int(loop_state["unavailable_xss_decisions"])
    state.refused_retry_decisions = int(loop_state["refused_retry_decisions"])
    state.bola_replans = int(loop_state["bola_replans"])
    state.blocked_bola_decisions = int(loop_state["blocked_bola_decisions"])
    state.sweep_latched = bool(loop_state["sweep_latched"])
    state.sweep_rounds_total = int(loop_state["sweep_rounds_total"])
    state.sweep_rounds_left = int(loop_state["sweep_rounds_left"])
    state.sweep_open = bool(loop_state["sweep_open"])
    (state.sweep_held_outcome,) = stored.collections["sweep_held_outcome"]
    (state.last_bola_pending,) = stored.collections["last_bola_pending"]


def restore_accumulator(acc: Any, state: RestoredParticipant) -> None:
    """Replace the accumulator's collections from the store, keeping the objective node the
    constructor built from the rebuilt spec (2.1). Release state: J-5 step 3."""
    col = state.collections
    for name in _ACC_SCALARS:
        setattr(acc, name, int(state.scalars[name]))
    ledger = acc.token_usage
    with ledger._lock:
        ledger._counts = {
            role: dict(counts) for role, counts in dict(state.scalars["token_usage"]).items()
        }
    for name in _ACC_LISTS:
        setattr(acc, name, list(col.get(name, [])))
    acc.nodes = [acc.nodes[0], *col.get("nodes", [])]
    for name in _ACC_DICTS:
        setattr(acc, name, {key: value for key, value in col.get(name, [])})
    for name in _ACC_SETS:
        setattr(acc, name, set(col.get(name, [])))
    (acc.last_no_progress_candidates,) = col.get("last_no_progress_candidates", [None])
    restore_release_checkpoint(acc, int(state.scalars["release_withdrawals"]))


def seeded_scope_matches(spec: ObjectiveSpec, run_id: str, restored_assets: Sequence[Any]) -> bool:
    """The scope seeding the constructor makes from the rebuilt spec must open the stored assets
    (2.1, scope seeding); built on a throwaway accumulator, which does no I/O."""
    fresh = _RunAccumulator(run_id, spec)
    seeded = list(fresh.assets)
    return list(restored_assets[: len(seeded)]) == seeded


# --------------------------------------------------------------------------- the plan
@dataclass(frozen=True)
class ResumePlan:
    """Built only by `validate_recovery`, from snapshots, before any write."""

    run_id: str
    checkpoint_round: int
    resume_round: int
    states: Mapping[str, RestoredParticipant]
    interrupted: tuple[str, ...] = ()
    result_lost: tuple[str, ...] = ()
    planner_interrupted: bool = False
    reserved: Mapping[str, tuple[int, int, int]] = field(default_factory=dict)
    decision: PlannerDecision | None = None
    tail_events: tuple[int, int] = (0, 0)
    tail_traffic: tuple[int, int] = (0, 0)
    start_paused: bool = False
    impact_possible: bool = False
    abandoned_before_checkpoint: bool = False
    archive_max_seq: int = 0
    events_sha256: str = ""
    first_gap_archived: bool = False

    def recovered_event(self) -> dict[str, Any]:
        """Data of the `run_recovered` witness: IDs in the form the tail already published."""
        return {
            "checkpoint_round": self.checkpoint_round,
            "resume_round": self.resume_round,
            "tail_events": list(self.tail_events),
            "interrupted_intents": list(self.interrupted),
            "result_lost_intents": list(self.result_lost),
            "tail_traffic": list(self.tail_traffic),
            "impact": "possible" if self.impact_possible else "none_observed",
            "abandoned_before_checkpoint": self.abandoned_before_checkpoint,
            "index_coverage": "incomplete",
        }


@dataclass(frozen=True)
class Binding:
    """What the entry point rebuilt: the spec, the digest of the effective record it read, and
    what `describe_engine` computed without building the engine."""

    spec: ObjectiveSpec
    effective_sha256: str
    compat_json: bytes | None
    capability_digest: str
    config_error: str = ""


SPEC_SHAPE_METADATA_KEYS = ("scan_profiles", "goal_kind", "auth_header_status")


def spec_shape_digest(spec: ObjectiveSpec) -> str:
    """Canonical JSON of the closed parts of a spec; the objective text and free metadata are
    not in it (3.6)."""
    shape = {
        "scope": to_jsonable(spec.scope),
        "constraints": to_jsonable(spec.constraints),
        "required_work": to_jsonable(spec.required_work),
        "document_hashes": to_jsonable(spec.document_hashes),
        # Iter49: a run with requirements binds its resume to the same U1..Un catalog; a run
        # without them keeps its digest.
        **({"requirements": list(spec.requirements)} if spec.requirements else {}),
        # Iter51: an opted-in ledger projection or core_compat run resumes only under the same
        # settings; a run at the defaults keeps its digest.
        **(
            {"ledger_projection": spec.ledger_projection}
            if spec.ledger_projection != LEDGER_PROJECTION_DEFAULT else {}
        ),
        **(
            {"ledger_fold_threshold_bytes": spec.ledger_fold_threshold_bytes}
            if spec.ledger_fold_threshold_bytes is not None else {}
        ),
        **({"core_compat": True} if spec.core_compat else {}),
        # Iter52: a compact_schema run resumes only under the same planner prompt mode (its
        # decision schema is stricter); a run at the default keeps its digest.
        **(
            {"planner_prompt_mode": spec.planner_prompt_mode}
            if spec.planner_prompt_mode != PLANNER_PROMPT_MODE_DEFAULT else {}
        ),
        # Iter53: a run with explicit Pi compaction settings resumes only under the same ones;
        # a run without the block keeps its digest.
        **(
            {"pi_compaction": to_jsonable(spec.pi_compaction)}
            if spec.pi_compaction is not None else {}
        ),
        # Iter54: a run_notes run resumes only as one; a run without it keeps its digest.
        **({"run_notes": True} if spec.run_notes else {}),
        "metadata": {
            key: spec.metadata[key] for key in SPEC_SHAPE_METADATA_KEYS if key in spec.metadata
        },
    }
    return sha256_hex(canonical(shape))


def compat_document(
    *, context_mode: str, assurance_policy: Any, harness_version: str, evaluator_version: str,
    run_notes: bool = False,
) -> bytes:
    """The closed-grammar compatibility document of 3.6."""
    policy = None if assurance_policy is None else getattr(assurance_policy, "policy_version", "")
    participants = dict(PARTICIPANT_VERSIONS)
    if context_mode == CONTEXT_MODE_PI_COMPACTION:
        # Iter53: only a pi_compaction run names its optional participant; every other mode
        # keeps the bytes it had.
        participants.update(OPTIONAL_PARTICIPANT_VERSIONS)
    if run_notes:
        # Iter54: only a run_notes run names its participant; every other run keeps its bytes.
        participants.update(RUN_NOTES_PARTICIPANT_VERSIONS)
    return canonical({
        "format_version": FORMAT_VERSION,
        "participants": participants,
        "harness_version": harness_version,
        "settlement_evaluator_version": evaluator_version,
        "context_mode": context_mode,
        "assurance_policy": policy,
    })


# --------------------------------------------------------------------------- validation
def _natural(value: Any) -> bool:
    return type(value) is int and 0 <= value < 2**63


def _events(archive: sqlite3.Connection, run_id: str) -> list[tuple[int, str, dict[str, Any]]]:
    rows = archive.execute("SELECT seq, event, body FROM public_events ORDER BY seq").fetchall()
    out = []
    for seq, name, body in rows:
        try:
            parsed = json.loads(body)
            if (
                not isinstance(parsed, dict) or not _natural(seq) or seq == 0
                or parsed["event"] != name or parsed["run_id"] != run_id
                or not _natural(parsed["seq"]) or parsed["seq"] != seq
                or not _natural(parsed["round_index"]) or not isinstance(parsed["data"], dict)
            ):
                raise ValueError
            data = parsed["data"]
            if TAIL_TABLE.get(name) in (INTENT, COMPLETION, LATE) and (
                not isinstance(parsed["intent_id"], str) or not parsed["intent_id"]
            ):
                raise ValueError
            if name == EngineEventType.INTENT_COMPLETED.value and (
                not isinstance(data["stop_reason"], str) or not data["stop_reason"]
                or not _natural(data["steps"]) or not _natural(data["tool_calls"])
                or type(data["progressed"]) is not bool
            ):
                raise ValueError
            if name == EngineEventType.WORKER_EVENT.value:
                event = data["worker_event"]["event"]
                if not isinstance(event, str) or not event:
                    raise ValueError
            if name == EngineEventType.CHECKPOINT_CLOSED.value and not isinstance(
                data["reason"], str
            ):
                raise ValueError
            if name == EngineEventType.ENGINE_RUN_STARTED.value and not isinstance(
                data.get("constraints", {}), dict
            ):
                raise ValueError
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise RecoveryRefused("checkpoint_corrupt", "event body") from exc
        out.append((seq, name, parsed))
    return out


def _table(db: sqlite3.Connection, name: str) -> bool:
    return db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def check_archive(archive: sqlite3.Connection, run_id: str) -> list[tuple[int, str, dict]]:
    """Rows 4 to 8: the archive state that decides before the store is looked at."""
    events = _events(archive, run_id)
    names = {name for _s, name, _b in events}
    if _table(archive, "runs") and archive.execute(
        "SELECT 1 FROM runs WHERE run=? AND current IS NOT NULL", (run_id,)
    ).fetchone():
        raise RecoveryRefused("run_settled")
    if EngineEventType.ENGINE_RUN_FINISHED.value in names:
        raise RecoveryRefused("run_settled")
    if (
        _table(archive, "receipts")
        and archive.execute("SELECT 1 FROM receipts WHERE run=? LIMIT 1", (run_id,)).fetchone()
    ) or EngineEventType.FINAL_SYNTHESIS.value in names or _table(archive, "pending_finalization"):
        raise RecoveryRefused("finalization_started")
    for _seq, name, body in events:
        if name == EngineEventType.CHECKPOINT_CLOSED.value:
            reason = str((body.get("data") or {}).get("reason", ""))
            raise RecoveryRefused("checkpoint_closed", reason if reason in CloseReason else "")
    if EngineEventType.RUN_RECOVERED.value in names:
        raise RecoveryRefused("recovery_limit_reached")
    if EngineEventType.CANCEL_REQUESTED.value in names:
        raise RecoveryRefused("cancel_pending")
    for _seq, name, body in events:
        if name == EngineEventType.ENGINE_RUN_STARTED.value:
            constraints = (body.get("data") or {}).get("constraints") or {}
            if constraints.get("context_mode") == "intent_lineage":
                raise RecoveryRefused("resume_unsupported_context_mode")
    return events


@dataclass(frozen=True)
class _Generation:
    generation: int
    kind: str
    round_index: int
    wave: int
    event_seq: int
    events_sha256: str
    traffic_seq: int
    items_sha256: str
    body: bytes
    row_sha256: str


def _validate_fields(states: Mapping[str, RestoredParticipant]) -> None:
    """Validate the v1 writer's declarations, including explicitly empty collections."""
    def require(valid: bool) -> None:
        if not valid:
            raise RecoveryRefused("checkpoint_corrupt", "participant fields")

    def fields(name, numbers, collections=(), other=()):
        state = states[name]
        require(set(state.scalars) == {*numbers, *other})
        require(all(_natural(state.scalars[k]) for k in numbers))
        require(set(state.collections) == set(collections))
        return state.scalars, state.collections

    acc, col = fields(
        ACCUMULATOR, (*_ACC_SCALARS, "release_withdrawals"),
        (*_ACC_LISTS, *_ACC_DICTS, *_ACC_SETS, "nodes", "last_no_progress_candidates"),
        ("token_usage",),
    )
    usage = acc["token_usage"]
    require(isinstance(usage, dict))
    for role, counts in usage.items():
        require(isinstance(role, str) and isinstance(counts, dict))
        require(all(isinstance(k, str) and _natural(v) for k, v in counts.items()))
    require(len(col["last_no_progress_candidates"]) == 1)
    for name in _ACC_DICTS:
        keys = set()
        for item in col[name]:
            require(isinstance(item, list) and len(item) == 2)
            key, value = item
            if name == "_public_worker_findings":
                require(isinstance(key, tuple) and len(key) == 2 and all(
                    isinstance(k, str) for k in key
                ))
            else:
                require(isinstance(key, str) and bool(key))
            require(key not in keys)
            keys.add(key)
            if name == "worker_artifacts":
                require(isinstance(value, types.WorkerExecutionArtifact) and value.intent_id == key)
    for name in _ACC_SETS:
        require(len(set(col[name])) == len(col[name]))
    for name, cls in {
        "decisions": PlannerDecision, "summaries": types.IntentExecutionSummary,
        "assets": types.DiscoveredAsset, "nodes": types.ExplorationNode,
        "edges": types.ExplorationEdge, "activity": types.ActivityRecord,
        "findings": types.Finding, "public_findings": types.Finding,
        "vulnerabilities": types.VulnerabilityRecord, "snapshots": types.EvidenceSnapshot,
        "skipped_intent_ids": str, "incomplete_work": IncompleteWork,
        "input_candidates": types.XssInputCandidate,
        "candidate_assessments": types.XssCandidateAssessment,
        "bola_candidates": types.BolaApiCandidate, "e2e_observations": types.E2EObservation,
    }.items():
        require(all(isinstance(item, cls) for item in col[name]))
    flags = {"permission_round_handled", "sweep_latched", "sweep_open"}
    other = flags | {"started_at", "work_elapsed_s"}
    loop, texts = fields(LOOP, set(LOOP_SCALARS) - other, LOOP_TEXTS, other)
    require(all(type(loop[k]) is bool for k in flags))
    require(isinstance(loop["started_at"], str) and bool(loop["started_at"]))
    require(loop["sweep_rounds_left"] <= loop["sweep_rounds_total"])
    require(all(len(texts[k]) == 1 for k in LOOP_TEXTS))
    require(texts["sweep_held_outcome"][0] in (None, "achieved", "incomplete"))
    pending = texts["last_bola_pending"][0]
    require(isinstance(pending, tuple) and all(isinstance(k, str) for k in pending))
    pause, _ = fields(PAUSE, (), other=("total_paused_s",))
    for value in (loop["work_elapsed_s"], pause["total_paused_s"]):
        require(type(value) in (float, int) and math.isfinite(value) and value >= 0)
    fields(AUTH_BUDGET, ("login_floor",))
    if PI_TRANSCRIPT in states:
        from base_harness.planner.pi_compaction import PiTranscriptState

        scalars, parts = fields(
            PI_TRANSCRIPT, ("entry_count", "compaction_count"), ("state", "entries")
        )
        require(len(parts["state"]) == 1)
        transcript = PiTranscriptState.from_dict(pi_transcript_data(states[PI_TRANSCRIPT]))
        require(transcript.compaction_count == scalars["compaction_count"])
    if RUN_NOTES in states:
        from base_harness.run_notes import STORE_VERSION, RunNote

        names = ["note_count", "store_version"]
        # Older v1 stores predate the high-water mark for removed notes.
        if "last_note_number" in states[RUN_NOTES].scalars:
            names.append("last_note_number")
        notes, _ = fields(RUN_NOTES, names, ("notes",))
        require(notes["store_version"] == STORE_VERSION)
        require(notes.get("last_note_number", 0) <= 9999)
        ids = {RunNote.from_dict(n).note_id for n in run_notes_data(states[RUN_NOTES])["notes"]}
        require(len(ids) == notes["note_count"])


def read_store(store: sqlite3.Connection, run_id: str) -> tuple[dict[str, Any], list[_Generation],
                                                                   dict[str, RestoredParticipant]]:
    """Rows 10 to 12 on the scratch copy of the store."""
    try:
        (user_version,) = store.execute("PRAGMA user_version").fetchone()
        if user_version != USER_VERSION:
            raise RecoveryRefused("checkpoint_format_unsupported", "user_version")
        meta_row = store.execute(
            "SELECT run_id, format_version, writer_token, effective_sha256, spec_shape_sha256, "
            "criteria_sha256, capability_digest, compat_json, compat_sha256, head_generation, "
            "head_sha256 FROM checkpoint_meta WHERE singleton=1"
        ).fetchone()
    except sqlite3.Error as exc:
        raise RecoveryRefused("checkpoint_corrupt", "meta") from exc
    if meta_row is None:
        raise RecoveryRefused("checkpoint_corrupt", "meta")
    keys = (
        "run_id", "format_version", "writer_token", "effective_sha256", "spec_shape_sha256",
        "criteria_sha256", "capability_digest", "compat_json", "compat_sha256",
        "head_generation", "head_sha256",
    )
    meta = dict(zip(keys, meta_row, strict=True))
    if meta["format_version"] != FORMAT_VERSION:
        raise RecoveryRefused("checkpoint_format_unsupported", "format_version")
    if meta["head_generation"] == 0:
        raise RecoveryRefused("checkpoint_empty")
    try:
        if store.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RecoveryRefused("checkpoint_corrupt", "integrity")
        rows = store.execute(
            "SELECT generation, kind, round_index, wave, committed_at, event_seq, events_sha256, "
            "traffic_seq, items_sha256, body, prev_sha256, row_sha256 FROM generations "
            "ORDER BY generation"
        ).fetchall()
        items = store.execute(
            "SELECT participant, collection, ordinal, body, body_sha256 FROM checkpoint_items"
        ).fetchall()
    except sqlite3.Error as exc:
        raise RecoveryRefused("checkpoint_corrupt", "read") from exc
    generations: list[_Generation] = []
    prev = ""
    for expected, row in enumerate(rows, start=1):
        names = (
            "generation", "kind", "round_index", "wave", "committed_at", "event_seq",
            "events_sha256", "traffic_seq", "items_sha256", "body", "prev_sha256", "row_sha256",
        )
        record = dict(zip(names, row, strict=True))
        if record["generation"] != expected or record["prev_sha256"] != prev:
            raise RecoveryRefused("checkpoint_corrupt", "chain")
        for column in ("traffic_seq", "event_seq", "round_index", "wave"):
            if not _natural(record[column]):
                raise RecoveryRefused("checkpoint_corrupt", column)
        if generations and (
            record["traffic_seq"] < generations[-1].traffic_seq
            or record["event_seq"] < generations[-1].event_seq
        ):
            raise RecoveryRefused("checkpoint_corrupt", "sequence regression")
        if generation_row_digest(record) != record["row_sha256"]:
            raise RecoveryRefused("checkpoint_corrupt", "row digest")
        prev = record["row_sha256"]
        generations.append(_Generation(
            record["generation"], record["kind"], record["round_index"], record["wave"],
            record["event_seq"], record["events_sha256"], record["traffic_seq"],
            record["items_sha256"], bytes(record["body"]), record["row_sha256"],
        ))
    if not generations or generations[-1].generation != meta["head_generation"] or (
        generations[-1].row_sha256 != meta["head_sha256"]
    ):
        raise RecoveryRefused("checkpoint_corrupt", "head")
    if sha256_hex(bytes(meta["compat_json"])) != meta["compat_sha256"]:
        raise RecoveryRefused("checkpoint_corrupt", "compat digest")
    digest_rows = []
    decoded: dict[tuple[str, str], dict[int, Any]] = {}
    for participant, collection, ordinal, body, body_sha in items:
        body = bytes(body)
        if sha256_hex(body) != body_sha:
            raise RecoveryRefused("checkpoint_corrupt", "item digest")
        digest_rows.append((participant, collection, ordinal, body_sha))
        try:
            decoded.setdefault((participant, collection), {})[ordinal] = decode(json.loads(body))
        except (CheckpointCorrupt, ValueError) as exc:
            raise RecoveryRefused("checkpoint_corrupt", "item body") from exc
    if items_digest(digest_rows) != generations[-1].items_sha256:
        raise RecoveryRefused("checkpoint_corrupt", "items digest")
    rounds = [g for g in generations if g.kind == "round"]
    if not rounds:
        raise RecoveryRefused("checkpoint_corrupt", "no round generation")
    try:
        heads = json.loads(rounds[-1].body)["participants"]
    except (ValueError, KeyError, TypeError) as exc:
        raise RecoveryRefused("checkpoint_corrupt", "round body") from exc
    known = {
        **PARTICIPANT_VERSIONS, **OPTIONAL_PARTICIPANT_VERSIONS, **RUN_NOTES_PARTICIPANT_VERSIONS,
    }
    if not isinstance(heads, dict) or not set(PARTICIPANT_VERSIONS) <= set(heads) <= set(known):
        raise RecoveryRefused("checkpoint_corrupt", "participants")
    states: dict[str, RestoredParticipant] = {}
    for name, head in heads.items():
        if not isinstance(head, dict) or not isinstance(head.get("scalars"), dict) or (
            not isinstance(head.get("counts"), dict)
        ):
            raise RecoveryRefused("checkpoint_corrupt", "participant header")
        if type(head.get("version")) is not int or head["version"] != known[name]:
            raise RecoveryRefused("checkpoint_compat_mismatch", f"participant {name}")
        try:
            scalars = {key: decode(value) for key, value in head["scalars"].items()}
        except CheckpointCorrupt as exc:
            raise RecoveryRefused("checkpoint_corrupt", "scalars") from exc
        collections: dict[str, list[Any]] = {}
        for collection, count in head["counts"].items():
            stored = decoded.pop((name, collection), {})
            if not _natural(count) or len(stored) != count or sorted(stored) != list(range(count)):
                raise RecoveryRefused("checkpoint_corrupt", "collection length")
            collections[collection] = [stored[i] for i in range(count)]
        states[name] = RestoredParticipant(head["version"], scalars, collections)
    if decoded:
        raise RecoveryRefused("checkpoint_corrupt", "unknown collection")
    if meta["run_id"] != run_id:
        raise RecoveryRefused("checkpoint_run_mismatch")
    try:
        _validate_fields(states)
        compat = json.loads(meta["compat_json"])
        if "participants" in compat:
            declared = compat["participants"]
            if (RUN_NOTES in states) != (RUN_NOTES in declared) or (
                PI_TRANSCRIPT in states and PI_TRANSCRIPT not in declared
            ):
                raise RecoveryRefused("checkpoint_corrupt", "optional participant")
    except (TypeError, ValueError, OverflowError, KeyError, IndexError, AttributeError) as exc:
        raise RecoveryRefused("checkpoint_corrupt", "participant fields") from exc
    return meta, generations, states


def _intent(body: Mapping[str, Any]) -> str:
    return str(body.get("intent_id") or "")


def _round(body: Mapping[str, Any]) -> int:
    value = body.get("round_index", 0)
    return value if isinstance(value, int) and not isinstance(value, bool) else -1


def validate_recovery(
    *,
    run_id: str,
    archive: sqlite3.Connection,
    store: sqlite3.Connection | None,
    binding_check: Callable[[Mapping[str, Any], Mapping[str, RestoredParticipant]], None],
    proof: bytes | None = None,
) -> ResumePlan:
    """Rows 4 to 17 on snapshots, in order; the first failing row decides the code."""
    events = check_archive(archive, run_id)
    if store is None:
        raise RecoveryRefused("checkpoint_missing")
    meta, generations, states = read_store(store, run_id)
    head = generations[-1]
    # Old generations have no observer epoch or body digest. Never downgrade a new head.
    header = json.loads(head.body)
    if "proof_epoch" in header or proof is not None:
        if proof is None or len(proof) != PROOF_RECORD.size:
            raise RecoveryRefused("checkpoint_closed", "late_secret")
        owner, observed, checked = PROOF_RECORD.unpack(proof)
        if (
            owner != hashlib.sha256(meta["writer_token"]).digest() or observed != checked
            or not _natural(header.get("proof_epoch")) or observed < header["proof_epoch"]
        ):
            raise RecoveryRefused("checkpoint_closed", "late_secret")
    # Row 13: the archive must not be behind the store.
    max_seq = events[-1][0] if events else 0
    if max_seq < head.event_seq:
        raise RecoveryRefused("archive_behind_checkpoint", "events")
    pairs = [(seq, name) for seq, name, _b in events if seq <= head.event_seq]
    if events_digest(pairs) != head.events_sha256:
        raise RecoveryRefused("archive_behind_checkpoint", "events digest")
    if "event_bodies_sha256" in header or "proof_epoch" in header:
        hasher = hashlib.sha256()
        for seq, name, body in events:
            if seq <= head.event_seq:
                hasher.update(canonical([seq, name, body]))
        if hasher.hexdigest() != header.get("event_bodies_sha256"):
            raise RecoveryRefused("archive_behind_checkpoint", "event bodies")
    traffic_max = 0
    if _table(archive, "traffic_entries"):
        (traffic_max,) = archive.execute(
            "SELECT coalesce(max(seq),0) FROM traffic_entries WHERE run_id=?", (run_id,)
        ).fetchone()
    if not _natural(traffic_max) or traffic_max < head.traffic_seq:
        raise RecoveryRefused("archive_behind_checkpoint", "traffic")
    plan = _classify_tail(run_id, meta, generations, states, events, traffic_max)
    # Rows 15 to 17 belong to the entry point's rebuilt spec and description.
    binding_check(meta, states)
    return plan


def _classify_tail(
    run_id: str,
    meta: Mapping[str, Any],
    generations: list[_Generation],
    states: Mapping[str, RestoredParticipant],
    events: list[tuple[int, str, dict[str, Any]]],
    traffic_max: int,
) -> ResumePlan:
    """Row 14: the default-deny tail table of 4.3."""
    last_round = max(i for i, g in enumerate(generations) if g.kind == "round")
    round_gen = generations[last_round]
    n = round_gen.round_index
    watermark = round_gen.event_seq
    dispatches = generations[last_round + 1:]
    for expected_wave, gen in enumerate(dispatches):
        if gen.kind != "dispatch" or gen.round_index != n + 1 or gen.wave != expected_wave:
            raise RecoveryRefused("checkpoint_corrupt", "dispatch after head")
    named: dict[str, tuple[int, int, int]] = {}
    decision: PlannerDecision | None = None
    dispatched_at: dict[str, int] = {}
    for gen in dispatches:
        try:
            body = json.loads(gen.body)
            if (
                body["wave"] != gen.wave or body["round_index"] != gen.round_index
                or not isinstance(body["intents"], list) or not body["intents"]
            ):
                raise CheckpointCorrupt("dispatch")
            for item in body["intents"]:
                intent = decode(item["id"])
                reserved = item["reserved"]
                if (
                    not isinstance(intent, str) or not intent or intent in named
                    or not isinstance(reserved, list) or len(reserved) != 3
                    or not all(_natural(v) for v in reserved) or reserved[0] != 1
                ):
                    raise CheckpointCorrupt("dispatch")
                named[intent] = tuple(reserved)
                dispatched_at[intent] = gen.event_seq
            if gen.wave == 0 and "decision" in body:
                decision = decode(body["decision"])
                if not isinstance(decision, PlannerDecision):
                    raise CheckpointCorrupt("decision")
        except (ValueError, KeyError, TypeError, CheckpointCorrupt) as exc:
            raise RecoveryRefused("checkpoint_corrupt", "dispatch body") from exc
    # H86/H90/H92a (f1985a1 + 66cab4a): reject duplicate intent IDs across historical
    # decisions or colliding with pending dispatches before restoring accumulator state.
    prior_intent_ids: set[str] = set()
    for prior_decision in states[ACCUMULATOR].collections.get("decisions", ()):
        if not isinstance(prior_decision, PlannerDecision):
            continue
        for prior_intent in prior_decision.intents:
            if not prior_intent.id or prior_intent.id in prior_intent_ids:
                raise RecoveryRefused("checkpoint_corrupt", "duplicate intent id")
            prior_intent_ids.add(prior_intent.id)
    if prior_intent_ids.intersection(named):
        raise RecoveryRefused("checkpoint_corrupt", "duplicate intent id")

    try:
        compat = json.loads(bytes(meta["compat_json"]))
    except ValueError as exc:
        raise RecoveryRefused("checkpoint_corrupt", "compat") from exc
    policy_named = bool(compat.get("assurance_policy"))
    abandoned = int(states[ACCUMULATOR].scalars.get("abandoned_intents", 0)) > 0
    tail = [(seq, name, body) for seq, name, body in events if seq > watermark]
    planning = False
    planner_tool = False
    completed: dict[str, int] = {}
    seen_intents: set[str] = set()
    for seq, name, body in tail:
        kind = TAIL_TABLE.get(name)
        if kind is None:
            raise RecoveryRefused("tail_unclassified", name if name in TAIL_TABLE else "")
        if kind.startswith("refuse:"):
            raise RecoveryRefused(kind.split(":", 1)[1])
        if kind in (PAUSE_EVENT, RELEASE):
            continue
        round_index = _round(body)
        if name == EngineEventType.WORKER_EVENT.value:
            inner = ((body.get("data") or {}).get("worker_event") or {}).get("event")
            if inner == "finding" and policy_named:
                raise RecoveryRefused("tail_state_published", "finalized finding")
            intent = _intent(body)
            if intent in completed and seq > completed[intent]:
                raise RecoveryRefused("tail_state_published", "after completion")
        if kind == LATE or (name == EngineEventType.WORKER_EVENT.value and round_index <= n):
            if round_index <= n and abandoned:
                continue
            if kind == LATE:
                raise RecoveryRefused("tail_unclassified", name)
        if round_index > n + 1:
            raise RecoveryRefused("tail_spans_rounds")
        if round_index != n + 1:
            raise RecoveryRefused("tail_unclassified", name)
        if kind == PLANNING:
            planning = True
            planner_tool |= name == EngineEventType.PLANNER_TOOL_CALL.value
            continue
        intent = _intent(body)
        if intent not in named:
            raise RecoveryRefused("tail_unaccounted")
        if seq <= dispatched_at[intent] or intent in completed:
            raise RecoveryRefused("tail_unaccounted", "intent order")
        seen_intents.add(intent)
        if kind == COMPLETION:
            completed[intent] = seq
    bound = {dispatched_at[intent] for intent in seen_intents}
    if len(bound) != len(dispatches):
        raise RecoveryRefused("tail_unbound")
    dispatched = tuple(intent for intent in named if intent in seen_intents)
    interrupted = tuple(i for i in named if i not in completed)
    result_lost = tuple(i for i in named if i in completed)
    nonempty = bool(named) or planning
    pause_events = [name for _s, name, _b in events if TAIL_TABLE.get(name) == PAUSE_EVENT]
    return ResumePlan(
        run_id=run_id,
        checkpoint_round=n,
        resume_round=n + 2 if nonempty else n + 1,
        states=states,
        interrupted=interrupted,
        result_lost=result_lost,
        planner_interrupted=planning and not named,
        reserved={intent: named[intent] for intent in named},
        decision=decision,
        tail_events=(tail[0][0], tail[-1][0]) if tail else (0, 0),
        tail_traffic=(round_gen.traffic_seq + 1, traffic_max)
        if traffic_max > round_gen.traffic_seq else (0, 0),
        start_paused=bool(pause_events) and pause_events[-1] == EngineEventType.RUN_PAUSED.value,
        impact_possible=bool(dispatched or named) or planner_tool,
        abandoned_before_checkpoint=abandoned,
        archive_max_seq=events[-1][0] if events else 0,
        first_gap_archived=any(
            name == EngineEventType.SECRET_COVERAGE_FIRST_GAP.value for _, name, _ in events
        ),
        events_sha256=events_digest((seq, name) for seq, name, _b in events),
    )


def apply_tail(acc: Any, plan: ResumePlan) -> None:
    """Effect of an accepted tail (4.3): the burned round is recorded, never dispatched again."""
    burned = plan.checkpoint_round + 1
    if plan.planner_interrupted:
        acc.incomplete_work.append(IncompleteWork(
            f"planner-round-{burned}", burned, "interrupted", INTERRUPTED_DETAIL,
        ))
    if plan.reserved:
        if plan.decision is not None:
            acc.record_decision(plan.decision)
        for intent, (intents, steps, tools) in plan.reserved.items():
            acc.intents_executed += intents
            acc.steps_used += steps
            acc.tool_calls_used += tools
            if intent in plan.result_lost:
                acc.incomplete_work.append(
                    IncompleteWork(intent, burned, "result_lost", RESULT_LOST_DETAIL)
                )
            else:
                acc.incomplete_work.append(
                    IncompleteWork(intent, burned, "interrupted", INTERRUPTED_DETAIL)
                )
    if plan.resume_round > plan.checkpoint_round + 1:
        acc.round_index = burned


__all__ = [
    "ACCUMULATOR_CLASSES",
    "LOOP_CLASSES",
    "OPTIONAL_PARTICIPANT_VERSIONS",
    "PARTICIPANT_VERSIONS",
    "PI_TRANSCRIPT",
    "TAIL_TABLE",
    "Binding",
    "RecoveryRefused",
    "RestoredParticipant",
    "ResumePlan",
    "apply_tail",
    "check_archive",
    "check_loop_quiescent",
    "compat_document",
    "export_accumulator",
    "export_auth_budget",
    "export_loop",
    "export_pause",
    "export_pi_transcript",
    "pi_transcript_data",
    "read_store",
    "restore_accumulator",
    "seeded_scope_matches",
    "spec_shape_digest",
    "validate_recovery",
]
