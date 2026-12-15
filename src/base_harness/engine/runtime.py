"""Iterative exploration engine: planner rounds, bounded concurrency, budgets, and cancellation.

Time budgets (RunConstraints.max_run_seconds & co.) are enforced here with monotonic deadlines:

* work deadline = start + max_run_seconds - finalize_reserve_s bounds round planning and worker
  scheduling; a planner round has its own deadline min(planner_round_timeout_s, work remaining);
* the final synthesis gets its own fresh deadline of finalize_reserve_s (the reserve), so it still
  runs after workers consumed the rest of the budget;
* deadlines are installed as the ambient scope (`base_harness.deadline`) in each planner/worker/
  finalize thread, so model and tool calls clip their timeouts to the remaining time.

Cancellation: a cancelled `CancellationToken` is observed by the planner, finalize and worker
waits too; an unfinished call gets ABANDON_GRACE_SECONDS (real time) and is then abandoned, so a
cancelled run settles as CANCELLED without waiting for the time budget.

Pause: a `PauseControl` request parks the run at the next safe checkpoint - the engine thread
before a planner round or before a round's intents are dispatched, and every running worker
between two of its steps, right before its next model call (`worker_pause_scope`, checkpoint
`before_worker_step`) - never inside a model call, tool call or publication. Concurrent parkers
share one park, whose time is added back to the work deadline once (`claim_paused_credit`) and,
by the same amount, to its linked child deadlines (an open permission-review window), so a pause
consumes neither the time budget nor a no-progress round, and the round's worker wait does not
abandon parked workers while the clock is stopped. The run reads `paused` and the pause clock runs
only while no active worker (`PauseControl.active_worker`) is still mid model or tool call.
Cancellation wakes a parked run at once. The cumulative parked time is capped
(PauseControl.max_total_pause_s); at the cap the gate closes and the work deadline expires, so the
run stops as deadline_exceeded. The loop's end closes the gate before finalization.

Honesty: Python threads and remote requests cannot be killed. On expiry (or cancellation) the
engine stops *waiting* after a short grace and abandons the thread; whatever it later returns is
discarded (`late_result_discarded` event while the run is open, silently counted once it has
settled) and never mutates run state: results, summaries, state, reports and engine events are not
touched. What is NOT guarded: an abandoned worker's raw side effects (durable traffic/transaction
records written by the proxy or tools, worker-side files) may still be appended after the run
settled, until that thread's clipped I/O returns. Those raw records are evidence of requests that
were actually sent; they are never folded into the settled result.

Wall-time bound: max_run_seconds + up to about 2 * ABANDON_GRACE_SECONDS (+ one poll period), since
finalize gets a fresh finalize_reserve_s after work stops (see RunConstraints).
"""

from __future__ import annotations

import inspect
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, nullcontext, suppress
from contextvars import ContextVar
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from typing import Any
from uuid import uuid4

from base_harness.bola_coverage import (
    bola_assessment_active,
    candidate_attempts,
    candidate_route_mismatches,
    effective_inventory_partial_counts,
    inventory_gaps,
    post_lead_investigated,
    post_lead_matches_source,
    post_lead_skip_reason,
)
from base_harness.contracts import ContractRunner
from base_harness.core_compat import CoreCompatError
from base_harness.core_compat_wiring import (
    CoreCompatState,
    core_intent_alias,
    duplicate_work_errors,
    lineage_proposal_filter,
    placeholder_task_errors,
    proposal_eligible,
    proposal_ledger,
    proposal_review_errors,
    proposal_reviews_of,
    repeated_work_errors,
    screen_proposals,
)
from base_harness.coverage import (
    BOLA_ARTIFACT,
    BOLA_CHECK,
    SQLI_ARTIFACT,
    SQLI_CHECK,
    BolaLedger,
    SqliLedger,
    bola_scope,
    bola_units,
    sqli_scope,
    sqli_units,
    target_origins,
)
from base_harness.coverage import scope_hash as coverage_scope_hash
from base_harness.deadline import (
    ABANDON_GRACE_SECONDS,
    MIN_PHASE_SECONDS,
    Clock,
    Deadline,
    DeadlineExceeded,
    deadline_scope,
)
from base_harness.discovery_release import (
    DiscoveryReleasePolicy,
    SnapshotObserver,
    routed_item_text,
)
from base_harness.errors import (
    ModelContextLimitError,
    ModelError,
    ModelExchangeCaptureError,
    PermissionDenialCode,
    PermissionRequestDenied,
    PlannerError,
    PlannerRefusalError,
    PlannerRoundBudgetExhausted,
    XssWorkflowPlanError,
)
from base_harness.intent_context import (
    POLICY_1,
    DisclosurePolicy,
    ExclusionState,
    IntentContextConflict,
    IntentContextStore,
    LineageContractError,
    LineageFault,
    LineageRejection,
    SnapshotFault,
    artifact_clean,
    dependency_skip_detail,
    dependency_unmet_reason,
)
from base_harness.pause_checkpoint import WorkerPauseCheckpoint, worker_pause_scope
from base_harness.protocols import (
    EventSink,
    IntentPlanner,
    IntentWorker,
    LineageHost,
    LineageOps,
    RunExporter,
    RunModelAudit,
    ToolExecutor,
    VulnerabilityRevalidator,
)
from base_harness.redaction import mask_known_secrets, sanitize_output_text
from base_harness.requirements import RequirementError, report_links, requirement_tracker
from base_harness.retry_requests import (
    SWEEP_END_COMPLETED,
    SWEEP_END_REFUSED,
    SWEEP_END_ROUNDS,
    SWEEP_END_STOPPED,
    RetryLedger,
    RetryRejection,
    assessed_verdicts,
    build_retry_ledger,
    build_sweep_facts,
    dependents_of,
    retry_projection,
    retry_skip_detail,
    superseded_sources,
    sweep_candidates,
    sweep_marker,
    unchanged_retries,
    without_rejected_retries,
)
from base_harness.run_checkpoint import (
    CANCEL_CLOSE_UNRECORDED,
    CheckpointSupport,
    CheckpointWriter,
    CloseReason,
)
from base_harness.scan_selection import decode_scan_profiles
from base_harness.settlement import CONTRACT_PRODUCER, SettlementStore, verified_xss_rows
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_PI_COMPACTION,
    AssurancePolicy,
    EngineEvent,
    EngineEventType,
    EngineRunResult,
    EngineStopReason,
    EventType,
    EvidenceSnapshot,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    PlannerRoundFailure,
    PlannerRoundLimitSource,
    RunLifecycleStatus,
    StopReason,
    ToolStatus,
    VulnerabilityRecord,
    WorkerExecutionArtifact,
    declared_planner_guidance,
    fit_intents_to_budget,
    planner_guidance_dispatchable,
    redact_event_data,
    require_dispatchable_coverage,
    to_jsonable,
)
from base_harness.worker_profiles import effective_tools
from base_harness.xss_workflow import (
    CHAIN_TOOLS,
    chain_worker_tools,
    without_unavailable_xss_chains,
    xss_workflow_issue,
)

from .checkpoint import (
    ACCUMULATOR,
    AUTH_BUDGET,
    LOOP,
    PAUSE,
    PI_TRANSCRIPT,
    RUN_NOTES,
    RecoveryRefused,
    ResumePlan,
    RoundCheckpoint,
    apply_tail,
    pi_transcript_data,
    restore_accumulator,
    restore_round_loop,
    run_notes_data,
)
from .lineage import (
    LINEAGE_OPS,
    LINEAGE_UNAVAILABLE,
    RoundAdmission,
    fault_name,
    merge_prerequisites,
)
from .pause import PauseControl as PauseControl
from .permissions import CancellationToken as CancellationToken
from .permissions import (
    GrantFence,
    GrantWithdrawal,
    _denial_code,
    _permission_digest,
    _revision_comparison,
    _valid_revision,
    _with_approved_http_scope,
)
from .permissions import PermissionWindow as PermissionWindow
from .permissions import _ReviewedPermission as _ReviewedPermission
from .round_state import RoundLoopState, RoundPause
from .run_events import RunEvents, _PlannerEventAdapter
from .run_events import mask_public_event_secrets as mask_public_event_secrets
from .run_finalization import finalize_run, finalize_synthesis, restore_sweep_outcome
from .run_state import _RunAccumulator as _RunAccumulator
from .run_state import unconfirmed_required_work as unconfirmed_required_work


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _expired_at(deadline: Deadline, returned_at: float) -> bool:
    return deadline.expires_at is not None and returned_at >= deadline.expires_at


_POLL_S = 0.02  # engine-side polling period while waiting on a bounded thread (real seconds)
_PLANNER_RETRY_BASE_S = 15.0  # first recovery cooldown; doubles per consecutive failure
_PLANNER_RETRY_MAX_S = 60.0
_PLANNER_RETRY_ERROR_CHARS = 300
# Cooldown slice sleeper; tests replace it (module attribute or engine argument) to run fast.
_cooldown_sleep: Callable[[float], None] = time.sleep
# Any of these anywhere in the cause chain keeps a planner failure terminal. A LineageFault is a
# host condition (for example the planner's all-id_excluded circuit breaker): never a recovery.
_TERMINAL_PLANNER_CAUSES = (
    LineageFault,
    XssWorkflowPlanError,
    PlannerRefusalError,
    PlannerRoundBudgetExhausted,
    ModelContextLimitError,
    DeadlineExceeded,
)


def _recoverable_planner_error(payload: object) -> bool:
    """Fail closed: true only for a transient model failure with no terminal cause.

    Walks the whole `__cause__` chain. A cycle, a terminal cause, or the absence of a
    `ModelError` marked retryable (schema/validation errors, length, input too large,
    foreign exceptions) keeps the failure terminal.
    """
    if not isinstance(payload, BaseException) or isinstance(payload, XssWorkflowPlanError):
        return False
    seen: set[int] = set()
    retryable = False
    exc: BaseException | None = payload
    while exc is not None:
        if id(exc) in seen:
            return False
        seen.add(id(exc))
        if isinstance(exc, _TERMINAL_PLANNER_CAUSES):
            return False
        if isinstance(exc, ModelError) and exc.retryable is True:
            retryable = True
        exc = exc.__cause__
    return retryable


def _lineage_fault_cause(payload: object) -> LineageFault | None:
    """The first `LineageFault` in a planner failure's `__cause__` chain, if any."""
    seen: set[int] = set()
    exc = payload if isinstance(payload, BaseException) else None
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, LineageFault):
            return exc
        seen.add(id(exc))
        exc = exc.__cause__
    return None


_MAX_PREREQUISITE_OUTPUT_CHARS = 4096
_PREREQUISITE_TRUNCATED_SUFFIX = "\n...[truncated]"


def _bound_prerequisite_text(
    text: str, *, known_secrets: tuple[str, ...] = ()
) -> str:
    """Redact credentials and cap upstream worker prose before passing to a dependent worker."""
    masked = sanitize_output_text(text)
    if known_secrets:
        masked = mask_known_secrets(masked, known_secrets)
    if len(masked) > _MAX_PREREQUISITE_OUTPUT_CHARS:
        keep = _MAX_PREREQUISITE_OUTPUT_CHARS - len(_PREREQUISITE_TRUNCATED_SUFFIX)
        return masked[:keep] + _PREREQUISITE_TRUNCATED_SUFFIX
    return masked


def _prerequisite_outputs_for(
    item: IntentTask,
    acc: _RunAccumulator,
    *,
    known_secrets: tuple[str, ...] = (),
) -> tuple[tuple[str, str], ...]:
    """Upstream worker prose of `depends_on`, built when the wave is prepared.

    Discovery items are not built here (Iter43 H5): `_routed_discovery_items` builds them at
    delivery, from the release state of that moment."""
    return tuple(
        (
            dep,
            _bound_prerequisite_text(
                acc.worker_artifacts[dep].result.final_text,
                known_secrets=known_secrets,
            ),
        )
        for dep in item.depends_on
    )


_MAX_ROUTED_DISCOVERIES = 10


def _routed_discovery_items(
    item: IntentTask,
    acc: _RunAccumulator,
    *,
    known_secrets: tuple[str, ...] = (),
) -> tuple[tuple[str, str], ...]:
    """H5: the bounded discovery items of a routed worker, built immediately before it starts.

    Only a record whose ID is released at this refresh yields an item; an item that the
    existing masking would change is not emitted (RFC 3.3, "What a routed worker sees")."""
    if not item.discovery_ids:
        return ()
    acc.refresh_release()
    released = acc.released_discovery_ids()
    recorded: dict[str, Any] = {}
    for discovery in acc.discovery_records():
        recorded.setdefault(discovery.discovery_id, discovery)
    outputs: list[tuple[str, str]] = []
    for identifier in item.discovery_ids[:_MAX_ROUTED_DISCOVERIES]:
        discovery = recorded.get(identifier)
        if discovery is None or identifier not in released:
            continue
        text = routed_item_text(
            discovery,
            lambda raw: _bound_prerequisite_text(raw, known_secrets=known_secrets),
        )
        if text is not None:
            outputs.append((f"discovery:{identifier}", text))
    return tuple(outputs)


def _accepts_keyword(fn: Callable[..., Any], name: str) -> bool:
    """Whether `fn` can be called with keyword `name` (an unreadable signature: no)."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return any(
        p.kind is inspect.Parameter.VAR_KEYWORD
        or (
            p.name == name
            and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        )
        for p in params.values()
    )


# ENH-06: the dispatch record of the run executing on this thread (set by `run`, read at the top
# of `_execute_round_intents`). It returns False when the wave must not start.
_DISPATCH_RECORDER: ContextVar[Callable[[int, tuple[IntentTask, ...]], bool] | None] = ContextVar(
    "base_harness_checkpoint_dispatch", default=None
)


def _intent_budget(item: IntentTask) -> dict[str, Any]:
    return {"id": item.id, "max_steps": item.max_steps, "max_tool_calls": item.max_tool_calls}


_REVIEW_ERRORS = frozenset({"gate_error", "gate_unavailable", "reviewer_unavailable"})


def _independent_document(item: IntentTask) -> bool:
    """Only pinned document work can proceed without the refused batch."""
    return (
        item.profile_id in {"document_summary", "document_comparison"}
        and bool(item.inputs)
        and not item.tools and item.max_tool_calls == 0
        and not item.depends_on and not item.prior_intent_refs and not item.discovery_ids
        and not item.retry_of
    )


class _RuntimeEvents(RunEvents):
    """Attach the host's review outcome to the terminal event before public masking."""

    permission_review: dict[str, Any] | None = None

    def _public_event_data(self, name: str, data: dict[str, Any]) -> dict[str, Any]:
        if name == EngineEventType.ENGINE_RUN_FINISHED.value and self.permission_review:
            data = {**data, "permission_review": self.permission_review}
        return super()._public_event_data(name, data)


class ExplorationEngine:
    """Executes iterative Planner -> Intent Workers -> State Feedback -> Planner rounds.

    A permission recovery gate must stage a grant before returning approval.
    Staging does not apply the grant: the engine applies it only after recording
    the review and checking that the window is still open. The grant itself must
    be a short, non-blocking update to the run's in-memory approval ledger.
    """

    # ENH-06: what the assembly layer wires for round checkpoints (the run's proof source, index
    # initialization, late-secret observer, login floor). None: this engine cannot checkpoint.
    checkpoint_support: CheckpointSupport | None = None
    # Iter76/77: run directory for `intent-lineage` SQLite archive + receipt persistence.
    lineage_archive_dir: Path | None = None
    last_lineage_archive_error: str | None = None

    def __init__(
        self,
        planner: IntentPlanner,
        worker: IntentWorker,
        *,
        planner_executor: ToolExecutor | None = None,
        revalidator: VulnerabilityRevalidator | None = None,
        exporter: RunExporter | None = None,
        permission_gate: Callable[..., bool | _ReviewedPermission] | None = None,
        permission_recovery_gate: Callable[
            [tuple[dict[str, Any], ...], Callable[[Callable[[], None]], bool], Mapping[str, Any]],
            bool,
        ]
        | None = None,
        document_reader: Callable[[str, str], str] | None = None,
        permission_approval_mode: str = "interactive",
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Clock = time.monotonic,
        capability_digest: str | None = None,
        model_capture: RunModelAudit | None = None,
        event_secrets: Callable[[], tuple[str, ...]] | None = None,
        contract_runner: ContractRunner | None = None,
        assurance_policy: AssurancePolicy | None = None,
        checklist: Mapping[str, Any] | None = None,
        cooldown_sleep: Callable[[float], None] | None = None,
        lineage_host: LineageHost | None = None,
        grant_fence: GrantFence | None = None,
        lineage_ops: LineageOps | None = None,
        lineage_policy: DisclosurePolicy | None = None,
        discovery_release: DiscoveryReleasePolicy | None = None,
        core_compat_state: CoreCompatState | None = None,
        lineage_archive_dir: Path | None = None,
    ) -> None:
        if lineage_archive_dir is not None:
            self.lineage_archive_dir = lineage_archive_dir
        # Iter51: the run's core_compat holder (proposal ledger, optional question/access
        # ledgers). Read and written only in a spec.core_compat run; one is made when none was
        # given. Every other run never touches it.
        self.core_compat_state = core_compat_state
        # Iter43 slice C: the host's discovery release policy. None releases nothing.
        self._discovery_release = discovery_release
        # Intent-lineage mode only (RFC v6, sections 5.5 and 5.6): the host's exclusion inputs,
        # the assembly layer's grant fence and the `lineage_ops` seam. A legacy run reads none.
        self._lineage_host = lineage_host
        self._grant_fence = grant_fence
        self._lineage_ops = lineage_ops if lineage_ops is not None else LINEAGE_OPS
        # Test seam: the policy the run's store is built with. Handoffs always expect POLICY_1.
        self._lineage_policy = lineage_policy if lineage_policy is not None else POLICY_1
        # Planner-recovery cooldown sleeper; None uses the module default at call time.
        self._sleep_override = cooldown_sleep
        # Bound checklist PDF (provenance and row index), published with the result as is. The
        # engine never reads it: it adds no rule, receipt or completion condition.
        self._checklist = checklist
        # Host contract checks: the frozen catalog plus a durable-row reader injected by the
        # assembly layer (the engine never imports the traffic store).
        self._contract_runner = contract_runner
        # Frozen admission policy of a tier-aware run, published with the result. Each finding
        # occurrence is finalized against it when the worker's artifact is recorded. None is the
        # legacy engine (direct construction): worker findings are published as they are.
        self._assurance_policy = assurance_policy
        self._monotonic = monotonic
        self._capability_digest = capability_digest
        self._model_capture = model_capture
        self._event_secrets = event_secrets
        self._planner = planner
        self._worker = worker
        self._planner_executor = planner_executor
        self._revalidator = revalidator
        self._exporter = exporter
        self._permission_gate = permission_gate
        self._permission_recovery_gate = permission_recovery_gate
        self._document_reader = document_reader
        self._permission_approval_mode = permission_approval_mode
        self._clock = clock

    def _capture_keys(self) -> tuple[str, ...]:
        return tuple(self._model_capture.keys) if self._model_capture is not None else ()

    def _cooldown_sleep(self, seconds: float) -> None:
        (self._sleep_override or _cooldown_sleep)(seconds)

    def _timestamp(self) -> str:
        return self._clock().astimezone(UTC).isoformat()

    def _call_bounded(
        self,
        fn: Callable[[], Any],
        deadline: Deadline,
        token: CancellationToken | None = None,
        *,
        abandon_on_expiry: bool = False,
    ) -> tuple[str, Any, float]:
        """Run `fn` in a daemon thread under `deadline`; stop waiting shortly after it expires.

        Returns outcome, value/error, and the engine clock at completion or abandonment.
        Deadline expiry and cancellation normally allow ABANDON_GRACE_SECONDS. Initial
        permission review stops waiting at deadline expiry. An abandoned call keeps running,
        and the engine ignores its eventual result or error.
        """
        box: dict[str, Any] = {}
        done = Event()

        def target() -> None:
            with deadline_scope(deadline):
                try:
                    box["value"] = fn()
                except BaseException as exc:
                    box["error"] = exc
                finally:
                    box["returned_at"] = deadline.now()
                    done.set()

        Thread(target=target, daemon=True, name=f"engine-{deadline.label}").start()
        cancelled_at: float | None = None
        grace = 0 if abandon_on_expiry else ABANDON_GRACE_SECONDS
        while not done.wait(_POLL_S):
            remaining = deadline.remaining()
            if remaining is not None and remaining <= -grace:
                if done.is_set():
                    break
                return "timeout", None, deadline.now()
            if token is not None and token.is_cancelled():
                if cancelled_at is None:
                    cancelled_at = time.monotonic()
                elif time.monotonic() - cancelled_at >= ABANDON_GRACE_SECONDS:
                    if done.is_set():
                        break
                    return "cancelled", None, deadline.now()
        if "error" in box:
            return "error", box["error"], box["returned_at"]
        return "ok", box["value"], box["returned_at"]

    def _initial_permission(
        self,
        requests: tuple[dict[str, Any], ...],
        deadline: Deadline,
        token: CancellationToken,
        permission_intents: Mapping[int, tuple[str, ...]] | None = None,
    ) -> tuple[bool | None, dict[str, Any], bool]:
        """Return the reviewer's answer, denial details, and whether the run must stop."""
        if self._permission_gate is None:
            return False, {"reason_code": "gate_unavailable"}, False
        gate_parameters = inspect.signature(self._permission_gate).parameters.values()
        accepts_mapping = any(
            item.kind is inspect.Parameter.VAR_POSITIONAL for item in gate_parameters
        ) or sum(
            item.kind in {
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            }
            for item in gate_parameters
        ) >= 2
        gate_call = (
            partial(self._permission_gate, requests, permission_intents)
            if accepts_mapping else partial(self._permission_gate, requests)
        )
        outcome, answer, returned_at = self._call_bounded(
            gate_call, deadline, token, abandon_on_expiry=True
        )
        if outcome in {"cancelled", "timeout"} or _expired_at(deadline, returned_at):
            return None, {}, True
        try:
            if outcome == "error":
                raise answer
            if isinstance(answer, _ReviewedPermission):
                committed = token._commit_permission(deadline, answer.grant)
                return True, {}, not committed
            return (True, {}, False) if answer else (False, {"reason_code": "gate_denied"}, False)
        except PermissionRequestDenied as exc:
            diagnostic: dict[str, Any] = {"reason_code": _denial_code(exc.code)}
            if type(exc.request_index) is int and 0 <= exc.request_index < len(requests):
                diagnostic["request_index"] = exc.request_index
            elif exc.request_index is not None:
                diagnostic["revision_not_started_reason"] = "invalid_request_index"
            elif diagnostic["reason_code"] == "request_revision" and len(requests) > 1:
                diagnostic["revision_not_started_reason"] = "request_index_required"
            return False, diagnostic, False
        except Exception:
            return False, {"reason_code": "gate_error"}, False

    @property
    def assurance_policy(self) -> AssurancePolicy | None:
        return self._assurance_policy

    def run(
        self,
        spec: ObjectiveSpec | str,
        *,
        run_id: str | None = None,
        settlement_store: SettlementStore | None = None,
        publish_result: Callable[[EngineRunResult], None] | None = None,
        cancel_token: CancellationToken | None = None,
        pause_control: PauseControl | None = None,
        permission_window: PermissionWindow | None = None,
        on_event: Callable[[EngineEvent], None] | None = None,
        on_state: Callable[
            [
                ExplorationState,
                tuple[VulnerabilityRecord, ...],
                tuple[EvidenceSnapshot, ...],
                tuple[str, ...],
            ],
            None,
        ]
        | None = None,
        checkpoint: CheckpointWriter | None = None,
        resume: ResumePlan | None = None,
    ) -> EngineRunResult:
        """Run bounded iterative planning and execution until completion, limit, or cancel.

        Live snapshots reach `on_state` through one `SnapshotObserver` (Iter43 3.3): in build
        order, and nothing after the seal. When the loop or the finalization raises, the last
        installed snapshot is replaced by its failure projection before the exception leaves.
        """
        observer = SnapshotObserver(on_state)
        # Scope every recorder change in _run_observed to this call, including nested runs.
        recorder_token = _DISPATCH_RECORDER.set(None)
        try:
            with ExitStack() as run_scope:
                return self._run_observed(
                    spec, run_id=run_id, settlement_store=settlement_store,
                    publish_result=publish_result, cancel_token=cancel_token,
                    pause_control=pause_control, permission_window=permission_window,
                    checkpoint=checkpoint, resume=resume,
                    on_event=on_event, observer=observer, run_scope=run_scope,
                )
        except BaseException:
            observer.fail()
            raise
        finally:
            _DISPATCH_RECORDER.reset(recorder_token)

    def _run_observed(
        self,
        spec: ObjectiveSpec | str,
        *,
        run_id: str | None,
        settlement_store: SettlementStore | None,
        publish_result: Callable[[EngineRunResult], None] | None,
        cancel_token: CancellationToken | None,
        pause_control: PauseControl | None,
        permission_window: PermissionWindow | None,
        on_event: Callable[[EngineEvent], None] | None,
        run_scope: ExitStack,
        observer: SnapshotObserver,
        checkpoint: CheckpointWriter | None,
        resume: ResumePlan | None,
    ) -> EngineRunResult:
        if resume is not None and checkpoint is not None:
            raise ValueError("a recovered run writes no checkpoint")
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        run_profile_ids = _planner_profile_ids(self._planner)
        # Capability ceiling at the run boundary, before any planning or settlement: a declared
        # coverage ledger needs positive evidence that the planner can dispatch its closing
        # profile. A set without it, or no snapshot at all (None), is an obligation no worker
        # of this run is known to close, so the run is refused instead of started.
        require_dispatchable_coverage(objective_spec, run_profile_ids)
        if objective_spec.core_compat and self.core_compat_state is None:
            self.core_compat_state = CoreCompatState()
        lineage_mode = objective_spec.constraints.context_mode == CONTEXT_MODE_INTENT_LINEAGE
        if lineage_mode and self._lineage_host is None:
            # Section 3.4: no exclusion inputs, no lineage run; never a pattern-scrub fallback.
            raise LineageFault(SnapshotFault.EXCLUSION)
        if settlement_store is None:
            # Low-level callers without an output directory receive an immutable result snapshot.
            with TemporaryDirectory() as directory:
                return ExplorationEngine._run_observed(
                    self,
                    spec,
                    run_id=run_id,
                    cancel_token=cancel_token,
                    pause_control=pause_control,
                    on_event=on_event,
                    publish_result=publish_result,
                    observer=observer, run_scope=run_scope,
                    permission_window=permission_window,
                    settlement_store=SettlementStore(Path(directory) / "settlement.sqlite3"),
                    checkpoint=checkpoint,
                    resume=resume,
                )
        effective_run_id = run_id if run_id is not None else uuid4().hex
        settlement_store.start(
            effective_run_id, objective_spec.criteria,
            # A contract run pins the catalog text its receipts are bound to, so settlement and
            # archive readers can reproduce them; other runs keep their schema unchanged.
            **(
                {"contract_catalog": self._contract_runner.catalog.canonical_text()}
                if self._contract_runner is not None and any(
                    rule.producer == CONTRACT_PRODUCER for rule in objective_spec.criteria.rules
                ) else {}
            ),
        )
        token = cancel_token if cancel_token is not None else CancellationToken()
        started_at = self._timestamp()
        if resume is not None:
            started_at = str(resume.states[LOOP].scalars["started_at"])
        state = RoundLoopState(started_at)

        acc = _RunAccumulator(
            effective_run_id, objective_spec, self._assurance_policy,
            discovery_release=self._discovery_release,
        )
        events = _RuntimeEvents(
            run_id=effective_run_id,
            archive_max_seq=resume.archive_max_seq if resume is not None else 0,
            acc=acc,
            observer=observer,
            timestamp=self._timestamp,
            capture_keys=self._capture_keys,
            event_secrets=self._event_secrets,
            on_event=on_event,
            note_event=checkpoint.note_event if checkpoint is not None else None,
        )
        emit = events.emit
        notify_state = events.notify_state
        # A refresh that newly withholds or suspends: counts per reason code, no value, no ID.
        acc.release.listener = lambda counts: emit(
            EngineEventType.DISCOVERY_RELEASE_CHANGED, round_index=acc.round_index,
            counts=dict(counts),
        )
        checkpoint_support = self.checkpoint_support
        if checkpoint_support is not None and (resume is None or not resume.first_gap_archived):
            checkpoint_support.set_gap_listener(events.report_first_gap)
            run_scope.callback(checkpoint_support.set_gap_listener, None)
        if resume is not None:
            # J-5, in this order, before the first snapshot, planner state or prerequisite:
            # coverage is marked incomplete, then the collections are restored (and, with
            # Iter43 slice C, every restored discovery is withheld).
            if checkpoint_support is None:
                raise ValueError("this engine cannot recover a run")
            checkpoint_support.mark_resumed()
            restore_accumulator(acc, resume.states[ACCUMULATOR])
            apply_tail(acc, resume)
            checkpoint_support.restore_login_floor(
                int(resume.states[AUTH_BUDGET].scalars["login_floor"])
            )
            if pause_control is not None:
                pause_control.restore_total_paused(
                    float(resume.states[PAUSE].scalars["total_paused_s"])
                )
        lineage_store: IntentContextStore | None = None
        if lineage_mode:
            acc.enable_lineage()
            lineage_store = IntentContextStore(
                effective_run_id, self._lineage_policy, self._assurance_policy is not None,
            )
        lineage_ops = self._lineage_ops
        lineage_host = self._lineage_host
        lineage_origins = tuple(objective_spec.scope.target_urls)
        if checkpoint is not None:
            checkpoint.bind_emit(emit)
        if resume is None:
            emit(
                EngineEventType.ENGINE_RUN_STARTED,
                **(
                    {"capability_digest": self._capability_digest}
                    if self._capability_digest else {}
                ),
                objective=objective_spec.objective,
                constraints=objective_spec.constraints,
                scope=objective_spec.scope,
            )
        notify_state()

        constraints = objective_spec.constraints
        # A one-step run still gets one planner decision; larger runs keep one model step
        # for the optional terminal assessment. All ordinary planner/worker reservations
        # use this shared work ceiling.
        assessment_steps = 1 if constraints.max_total_steps > 1 else 0
        work_step_limit = constraints.max_total_steps - assessment_steps
        run_seconds = constraints.max_run_seconds
        reserve_s = constraints.finalize_reserve_s
        work_deadline = Deadline.after(
            None if run_seconds is None else run_seconds - reserve_s,
            clock=self._monotonic,
            label="run",
            request_timeout_s=constraints.request_timeout_s,
        )
        # The planner's per-intent schema maxima cap a budget retry's hint floor; a planner
        # that exposes none leaves the hint uncapped (retry_requests.budget_floor).
        planner_limits = getattr(self._planner, "loop_limits", None)
        intent_caps: dict[str, int | None] = {
            key: value if type(value) is int else None
            for key, value in (
                ("max_intent_steps", getattr(planner_limits, "max_steps", None)),
                ("max_intent_tool_calls", getattr(planner_limits, "max_tool_calls", None)),
            )
        }
        # A planner written before the keyword existed is not passed it; it still gets the
        # sweep rounds and the engine's retries-only rule.
        planner_takes_sweep = _accepts_keyword(self._planner.decide, "final_review_sweep")

        def end_sweep(outcome: str, round_index: int) -> None:
            if not state.sweep_open:
                return
            state.sweep_open = False
            emit(
                EngineEventType.FINAL_REVIEW_SWEEP_FINISHED, round_index=round_index,
                outcome=outcome, rounds_used=state.sweep_rounds_total - state.sweep_rounds_left,
            )
            state.sweep_rounds_left = 0

        # The run catalog the planner validated against; the engine rechecks declared XSS
        # chains (including delayed_fire, which stamps no tools) against the same names.
        planner_catalog = getattr(self._planner, "catalog", None)
        available_tools = (
            frozenset(planner_catalog.names())
            if planner_catalog is not None and callable(getattr(planner_catalog, "names", None))
            else None
        )
        # None for a run that declares no BOLA coverage; such a run takes none of the ledger paths.
        coverage_scope = bola_scope(objective_spec)
        # The SQLi query-parameter ledger is independent of the BOLA variables above.
        sqli_declared_scope = sqli_scope(objective_spec)

        def capture_failed() -> bool:
            if self._model_capture is None or not self._model_capture.failed:
                return False
            state.final_status = RunLifecycleStatus.FAILED
            state.final_reason = EngineStopReason.MODEL_EXCHANGE_CAPTURE_FAILED
            state.final_error = ModelExchangeCaptureError.code
            return True

        def handle_cancel() -> None:
            state.final_status = RunLifecycleStatus.CANCELLED
            state.final_reason = EngineStopReason.CANCELLED
            state.final_error = token.reason or "cancelled"
            if not state.cancel_emitted:
                state.cancel_emitted = True
                emit(EngineEventType.CANCEL_REQUESTED, reason=state.final_error)

        def defer_xss_decision(
            decision: PlannerDecision, issue: tuple[str, str, str], round_index: int
        ) -> bool:
            """Reject an incomplete verification chain before approval or worker launch.

            Return true for one bounded follow-up planner round, otherwise settle as REVIEW.
            """
            issue_id, reason, detail = issue
            acc.record_decision(
                replace(decision, intents=(), permission_requests=(), permission_intents={})
            )
            for pending in decision.intents:
                acc.note_skipped(
                    pending.id, round_index,
                    reason if pending.id == issue_id else "xss_workflow_replanned",
                )
                acc.add_incomplete(
                    pending.id, round_index,
                    reason if pending.id == issue_id else "xss_workflow_replanned",
                    detail,
                )
                emit(
                    EngineEventType.INTENT_SKIPPED,
                    round_index=round_index,
                    intent_id=pending.id,
                    reason=reason if pending.id == issue_id else "xss_workflow_replanned",
                )
            notify_state()
            can_replan = constraints.max_rounds == 0 or round_index < constraints.max_rounds
            if state.xss_replans < 1 and can_replan:
                state.xss_replans += 1
                return True
            state.final_reason = EngineStopReason.XSS_REVIEW
            return False

        if self._model_capture is not None:
            try:
                self._model_capture.prepare()
            except ModelExchangeCaptureError:
                capture_failed()
        # ENH-06: the work budget a round commit measures elapsed time against.
        work_budget_s = None if run_seconds is None else run_seconds - reserve_s
        first_round = 1
        if resume is not None:
            restore_round_loop(state, resume.states[LOOP])
            if work_budget_s is not None:
                # Time while the run was dead is not charged.
                work_deadline = Deadline.after(
                    max(0.0, work_budget_s - float(resume.states[LOOP].scalars["work_elapsed_s"])),
                    clock=self._monotonic,
                    label="run",
                    request_timeout_s=constraints.request_timeout_s,
                )
            first_round = resume.resume_round
        # Iter53: the planner's pi_compaction conversation is checkpointed with the round and
        # restored on resume; a store without it continues with a fresh conversation (its
        # first message then carries the whole restored state).
        pi_export = None
        if constraints.context_mode == CONTEXT_MODE_PI_COMPACTION:
            # Round numbers alone cannot distinguish a prior run under the same ID.
            planner_reset = getattr(self._planner, "pi_transcript_reset", None)
            if callable(planner_reset):
                planner_reset(effective_run_id)
            planner_export = getattr(self._planner, "pi_transcript_export", None)
            planner_restore = getattr(self._planner, "pi_transcript_restore", None)
            if callable(planner_export):
                pi_export = partial(planner_export, effective_run_id)
            if resume is not None and PI_TRANSCRIPT in resume.states and callable(
                planner_restore
            ):
                # An unreadable conversation: the run continues with a fresh one.
                with suppress(ValueError, RecoveryRefused):
                    planner_restore(
                        effective_run_id, pi_transcript_data(resume.states[PI_TRANSCRIPT])
                    )
        # Iter54: the worker's shared run notes store, in a run_notes run only. A fresh run
        # starts empty; a recovered run gets its checkpointed notes back, each re-screened by
        # the store (a note that fails, or a store that cannot be read, is dropped).
        notes_export = None
        notes_store = (
            getattr(self._worker, "run_notes_store", None) if objective_spec.run_notes else None
        )
        if notes_store is not None:
            notes_store.reset()
            notes_export = notes_store.to_dict
            if resume is not None and RUN_NOTES in resume.states:
                with suppress(ValueError, TypeError, RecoveryRefused):
                    notes_store.restore(run_notes_data(resume.states[RUN_NOTES]))

        pause = RoundPause(pause_control, token, work_deadline, emit)
        round_checkpoint = (
            None if checkpoint is None else RoundCheckpoint(
                checkpoint,
                support=checkpoint_support,
                acc=acc,
                state=state,
                event_lock=events.event_lock,
                token=token,
                pause_control=pause_control,
                work_deadline=work_deadline,
                work_budget_s=work_budget_s,
                first_round=first_round,
                pi_export=pi_export,
                notes_export=notes_export,
            )
        )
        _DISPATCH_RECORDER.set(
            round_checkpoint.record_dispatch if round_checkpoint is not None else None
        )
        lineage_archive = None
        self.last_lineage_archive_error = None
        if self.lineage_archive_dir is not None and (
            objective_spec.core_compat or lineage_mode
        ):
            import logging

            from base_harness.lineage_pkg_bridge import LineageArchiveSink

            try:
                lineage_archive = LineageArchiveSink.open_or_restore(
                    acc.run_id, self.lineage_archive_dir
                )
            except Exception as exc:
                self.last_lineage_archive_error = f"open_or_restore: {exc}"
                logging.getLogger(__name__).warning(
                    "lineage archive disabled for run %s: %s", acc.run_id, exc
                )
                lineage_archive = None
        rounds = (
            count(first_round) if constraints.max_rounds == 0
            else range(first_round, constraints.max_rounds + 1)
        )
        for round_index in rounds:
            if round_checkpoint is not None:
                # First statement of an iteration (J-3): before the sweep bookkeeping, the pause
                # gate and planner_round_started, so the head's watermark holds no event of this
                # round and a parked run has its last round on disk.
                round_checkpoint.commit(round_index)
            if lineage_archive is not None and (acc.decisions or acc.summaries):
                try:
                    lineage_archive.checkpoint_state(acc.build_state())
                except Exception as exc:
                    import logging

                    self.last_lineage_archive_error = f"checkpoint_round_{round_index}: {exc}"
                    logging.getLogger(__name__).warning(
                        "lineage archive checkpoint failed for run %s round %s: %s",
                        acc.run_id, round_index, exc,
                    )
            # A recoverable planner error retries the same round after a cooldown (bounded by
            # max_consecutive_planner_errors); every other path leaves this loop to stop the run.
            planner_retry: dict[str, Any] | None = None
            round_decided = False
            # A sweep round is spent when it starts, whatever the planner then decides.
            sweep_round: dict[str, Any] | None = None
            if state.sweep_rounds_left > 0:
                state.sweep_rounds_left -= 1
                sweep_round = sweep_marker(
                    state.sweep_rounds_total - state.sweep_rounds_left, state.sweep_rounds_left,
                )
            else:
                end_sweep(SWEEP_END_ROUNDS, round_index)
            while True:
                if capture_failed():
                    break
                if token.is_cancelled():
                    handle_cancel()
                    break
                pause.pause_checkpoint(round_index, "before_planner_round")
                if token.is_cancelled():
                    handle_cancel()
                    break
                if work_deadline.insufficient():
                    state.final_reason = EngineStopReason.DEADLINE_EXCEEDED
                    state.final_error = f"time budget exhausted before planner round {round_index}"
                    acc.add_incomplete(
                        f"planner-round-{round_index}", round_index, "timeout", state.final_error
                    )
                    break

                rem_intents = (
                    constraints.max_total_intents - acc.intents_executed - acc.reserved_intents
                )
                rem_steps = work_step_limit - acc.steps_used - acc.reserved_steps
                rem_tools = (
                    constraints.max_total_tool_calls - acc.tool_calls_used - acc.reserved_tool_calls
                )
                if rem_intents <= 0:
                    state.final_reason = EngineStopReason.MAX_TOTAL_INTENTS
                    break
                if rem_steps <= 0:
                    state.final_reason = EngineStopReason.MAX_TOTAL_STEPS
                    break
                if rem_tools <= 0 and acc.tool_calls_used > 0:
                    state.final_reason = EngineStopReason.MAX_TOTAL_TOOL_CALLS
                    break

                if planner_retry is None:
                    state.rounds_started += 1
                    emit(
                        EngineEventType.PLANNER_ROUND_STARTED,
                        round_index=round_index,
                        remaining_intents=rem_intents,
                        remaining_steps=rem_steps,
                        remaining_tool_calls=rem_tools,
                    )
                if lineage_store is not None:
                    # Seal every earlier round, then issue this round's input (section 5.6). A
                    # fault here ends the run before the planner is called.
                    try:
                        lineage_ops.seal_round(
                            lineage_store, acc, through_round=round_index - 1,
                            host=lineage_host, known_secrets=self._capture_keys(),
                            cancelled=token.is_cancelled(),
                        )
                        state.lineage_round_input, state.lineage_handoff = lineage_ops.issue_round(
                            lineage_store, acc, round_index=round_index, host=lineage_host,
                            origins=lineage_origins,
                        )
                        # Iter42: the links this round's planner input and retry ledger read.
                        acc.refresh_supersession(state.lineage_round_input)
                    except (LineageContractError, IntentContextConflict) as exc:
                        state.final_status = RunLifecycleStatus.FAILED
                        state.final_reason = EngineStopReason.PLANNER_ERROR
                        state.final_error = LINEAGE_UNAVAILABLE + fault_name(exc)
                        break
                # H4: the planner's discoveries, frontier and input queue read this refresh.
                acc.refresh_release()
                current_state = acc.build_state()
                sink = _PlannerEventAdapter(emit, round_index, acc.token_usage)
                round_spec = replace(
                    objective_spec,
                    constraints=replace(
                        constraints,
                        max_planner_steps_per_round=min(
                            constraints.max_planner_steps_per_round, rem_steps
                        ),
                        max_planner_tool_calls_per_round=min(
                            constraints.max_planner_tool_calls_per_round, rem_tools
                        ),
                    ),
                )
                # Advertise the normal planner cost. A decision-validation retry is charged before
                # intent fitting, so the effective worker plan still respects the shared budget.
                planner_max_steps = (
                    round_spec.constraints.max_planner_steps_per_round
                    if constraints.planner_tools
                    else 1
                )
                planner_max_tools = (
                    round_spec.constraints.max_planner_tool_calls_per_round
                    if constraints.planner_tools
                    else 0
                )
                round_deadline = work_deadline.child(
                    constraints.planner_round_timeout_s, label="planner_round"
                )
                decide = partial(
                    self._planner.decide, round_spec, current_state,
                    remaining_intents=rem_intents,
                    remaining_steps=max(0, rem_steps - planner_max_steps),
                    remaining_tool_calls=max(0, rem_tools - planner_max_tools),
                    executor=None if state.permission_round_handled else self._planner_executor,
                    event_sink=sink, run_id=effective_run_id,
                    **(
                        {
                            "intent_context": state.lineage_round_input,
                            "lineage_handoff": state.lineage_handoff,
                        }
                        if lineage_store is not None else {}
                    ),
                    **(
                        {"final_review_sweep": sweep_round}
                        if sweep_round is not None and planner_takes_sweep else {}
                    ),
                )

                if planner_retry is not None:
                    # Emitted only once the cooldown and every re-entry check have passed.
                    emit(
                        EngineEventType.PLANNER_ROUND_RETRY,
                        round_index=round_index,
                        **planner_retry,
                    )
                outcome, payload, returned_at = self._call_bounded(decide, round_deadline, token)
                cost = sink.close()
                exhaustion = payload.__cause__ if type(payload) is PlannerError else payload
                if outcome == "ok":
                    cost = (payload.planner_steps, payload.planner_tool_calls)
                elif isinstance(exhaustion, PlannerRoundBudgetExhausted):
                    cost = (exhaustion.steps, exhaustion.tool_calls)
                acc.record_planner_cost(*cost)
                if capture_failed():
                    break
                round_expired = _expired_at(round_deadline, returned_at)
                whole_run = _expired_at(work_deadline, returned_at)
                if outcome != "ok" or (round_expired and not token.is_cancelled()):
                    if token.is_cancelled():
                        handle_cancel()
                        break
                    timed_out_round = outcome == "timeout" or (
                        isinstance(payload, DeadlineExceeded)
                        or round_expired
                        or whole_run
                    )
                    if timed_out_round:
                        round_expired = outcome == "timeout" or round_expired
                        state.final_reason = EngineStopReason.DEADLINE_EXCEEDED
                        if whole_run:
                            detail = "run time budget exhausted"
                        elif round_expired:
                            detail = f"round timeout ({constraints.planner_round_timeout_s:g}s)"
                        else:  # a model call refused to start/retry: the round time is not used up
                            detail = f"time budget refused the model call ({payload})"
                        state.final_error = f"planner round {round_index} stopped: {detail}"
                        acc.add_incomplete(
                            f"planner-round-{round_index}",
                            round_index,
                            "timeout" if whole_run else "round_timeout",
                            state.final_error,
                        )
                        emit(
                            EngineEventType.PLANNER_ROUND_TIMEOUT,
                            round_index=round_index,
                            reason="run_deadline" if whole_run else "round_timeout",
                            abandoned=outcome == "timeout",
                        )
                        break
                    if (
                        outcome == "error"
                        and constraints.max_consecutive_planner_errors > 0
                        and not whole_run
                        and not round_expired
                        and not token.is_cancelled()
                        and _recoverable_planner_error(payload)
                    ):
                        if capture_failed():
                            break
                        error_text = str(payload) or type(payload).__name__
                        if (
                            state.consecutive_planner_errors
                            >= constraints.max_consecutive_planner_errors
                        ):
                            state.final_status = RunLifecycleStatus.FAILED
                            state.final_reason = EngineStopReason.PLANNER_ERROR
                            state.final_error = (
                                f"{error_text} (planner round {round_index} still failing after "
                                f"{state.consecutive_planner_errors} consecutive recovery attempts)"
                            )
                            break
                        state.consecutive_planner_errors += 1
                        cooldown_s = min(
                            _PLANNER_RETRY_BASE_S * (2 ** (state.consecutive_planner_errors - 1)),
                            _PLANNER_RETRY_MAX_S,
                        )
                        remaining = work_deadline.remaining()
                        if remaining is not None and remaining < cooldown_s + MIN_PHASE_SECONDS:
                            state.final_status = RunLifecycleStatus.FAILED
                            state.final_reason = EngineStopReason.PLANNER_ERROR
                            state.final_error = (
                                f"{error_text} (recovery cooldown {cooldown_s:g}s exceeds the "
                                f"remaining run time)"
                            )
                            break
                        waited = 0.0
                        interrupted = False
                        while waited < cooldown_s:
                            if token.is_cancelled():
                                handle_cancel()
                                interrupted = True
                                break
                            if capture_failed():
                                interrupted = True
                                break
                            slice_s = min(_POLL_S, cooldown_s - waited)
                            self._cooldown_sleep(slice_s)
                            waited += slice_s
                        if interrupted:
                            break
                        planner_retry = {
                            "attempt": state.consecutive_planner_errors,
                            "cooldown_s": cooldown_s,
                            "error": error_text[:_PLANNER_RETRY_ERROR_CHARS],
                        }
                        continue
                    if isinstance(payload, XssWorkflowPlanError):
                        state.final_status = RunLifecycleStatus.COMPLETED
                        state.final_reason = EngineStopReason.XSS_REVIEW
                        acc.add_incomplete(
                            f"planner-round-{round_index}", round_index,
                            "xss_workflow_plan", str(payload),
                        )
                        notify_state()
                    else:
                        if isinstance(exhaustion, PlannerRoundBudgetExhausted):
                            state.final_reason = EngineStopReason.PLANNER_ROUND_BUDGET
                            acc.add_incomplete(
                                f"planner-round-{round_index}", round_index, "budget",
                                f"{exhaustion.steps} planner steps, "
                                f"{exhaustion.tool_calls} tool calls; {payload}",
                            )
                            configured_limit = constraints.max_planner_steps_per_round
                            effective_limit = round_spec.constraints.max_planner_steps_per_round
                            state.planner_failure = PlannerRoundFailure(
                                round_index=round_index,
                                configured_limit=configured_limit,
                                effective_limit=effective_limit,
                                attempt_limit=exhaustion.attempt_limit,
                                limited_by=(
                                    PlannerRoundLimitSource.ROUND
                                    if effective_limit == configured_limit
                                    else PlannerRoundLimitSource.REMAINING_RUN_STEPS
                                ),
                            )
                            notify_state()
                        else:
                            state.final_status = RunLifecycleStatus.FAILED
                            state.final_reason = EngineStopReason.PLANNER_ERROR
                            fault = _lineage_fault_cause(payload)
                            # A host lineage fault reports its fixed fault text, as the seal and
                            # issue faults of this loop do; any other failure keeps its own text.
                            state.final_error = (
                                LINEAGE_UNAVAILABLE + fault.fault.value
                                if fault is not None
                                else str(payload) or type(payload).__name__
                            )
                    break
                decision = payload
                if self._model_capture is not None:
                    try:
                        self._model_capture.accept_decision(decision)
                    except ModelExchangeCaptureError:
                        capture_failed()
                        break
                state.consecutive_planner_errors = 0
                round_decided = True
                break
            if not round_decided:
                break

            decision = replace(decision, round_index=round_index)
            if objective_spec.requirements:
                # Iter49: whatever planner produced it, an intent links only to catalog IDs.
                decision = _known_requirement_links(objective_spec, decision)
            if objective_spec.core_compat:
                # Iter51 core_compat backstop, whatever planner produced the decision: checked
                # before any event names the decision and before any branch journals or records
                # it. A placeholder goal, an invalid proposal review (any action) or a COMPLETE
                # that leaves a proposal pending or queued refuses the decision and fails the
                # run closed; valid reviews are applied to the replayed ledger first.
                core_errors = _core_compat_screen(
                    self.core_compat_state, acc, decision, state.lineage_round_input,
                )
                if core_errors:
                    state.final_status = RunLifecycleStatus.FAILED
                    state.final_reason = EngineStopReason.PLANNER_ERROR
                    state.final_error = (
                        "planner decision refused (core_compat): " + "; ".join(core_errors)
                    )
                    break
            acc.round_index = round_index
            admission: RoundAdmission | None = None
            decision_intent_ids = [item.id for item in decision.intents]
            if lineage_store is not None:
                # G0 (section 5.5): every intent is journaled before any branch can leave the
                # round; from here on the engine works on the working decision only.
                decision, admission = lineage_ops.receive_decision(
                    decision, round_index=round_index, round_input=state.lineage_round_input,
                    handoff=state.lineage_handoff, final_ids=acc.lineage_final_ids(), journal=acc,
                    store=lineage_store, origins=lineage_origins,
                )
                decision_intent_ids = [receipt.public_id for receipt in admission.receipts]
            # H7: the event's decision texts pass rule D (every record for an ABORT).
            acc.refresh_release()
            public_summary, public_stop_reason = acc.public_decision_texts(decision)
            emit(
                EngineEventType.PLANNER_DECISION,
                round_index=round_index,
                action=decision.action,
                proposed_outcome=decision.proposed_outcome,
                summary=public_summary,
                intent_ids=decision_intent_ids,
                stop_reason=public_stop_reason,
                planner_steps=decision.planner_steps,
                planner_tool_calls=decision.planner_tool_calls,
            )
            if admission is not None:
                for receipt in admission.receipts:
                    if receipt.code is None:
                        continue
                    acc.note_skipped(receipt.public_id, round_index, "input_unavailable")
                    acc.add_incomplete(
                        receipt.public_id, round_index, "input_unavailable",
                        f"prior_intent_ref:{receipt.code.value}",
                    )
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index,
                        intent_id=receipt.public_id,
                        reason="input_unavailable",
                    )
            notify_state()

            def lineage_rejected(
                rejections: tuple[LineageRejection, ...],
                fenced: tuple[tuple[int, GrantWithdrawal], ...] = (),
                *,
                admission: RoundAdmission | None = admission,
                round_index: int = round_index,
            ) -> None:
                _emit_lineage_rejections(acc, emit, admission, round_index, rejections, fenced)

            def lineage_failed(
                exc: BaseException,
                *,
                admission: RoundAdmission | None = admission,
                round_index: int = round_index,
            ) -> None:
                _abort_lineage_round(acc, emit, admission, round_index, self._grant_fence)
                state.final_status = RunLifecycleStatus.FAILED
                state.final_reason = EngineStopReason.PLANNER_ERROR
                state.final_error = LINEAGE_UNAVAILABLE + fault_name(exc)
                notify_state()

            closure_errors = _requirement_closure_errors(objective_spec, acc, decision)
            if closure_errors:
                # Iter49 review: closures are checked before any branch records the decision
                # (cancel, BOLA replan, sweep, continue), so no unchecked closure is ever
                # recorded. A COMPLETE that cites invalid closures fails closed; any other
                # action proceeds without its closures.
                if decision.action is PlannerAction.COMPLETE:
                    state.final_status = RunLifecycleStatus.FAILED
                    state.final_reason = EngineStopReason.PLANNER_ERROR
                    state.final_error = (
                        "planner completion refused: " + "; ".join(closure_errors)
                    )
                    break
                decision = replace(decision, requirement_closures=())

            if token.is_cancelled():
                acc.record_decision(replace(decision, intents=()))
                for pending in decision.intents:
                    acc.note_skipped(pending.id, round_index, "cancelled")
                    acc.add_incomplete(pending.id, round_index, "cancelled")
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index,
                        intent_id=pending.id,
                        reason="cancelled",
                    )
                handle_cancel()
                break

            if decision.action is PlannerAction.COMPLETE:
                if coverage_scope is not None:
                    # Declared coverage: the ledger alone says what is left. Units out of
                    # scope and closed units are not open work; the limits below are unchanged.
                    ledger = _coverage_ledger(acc, coverage_scope)
                    inventory_pending: tuple[Any, ...] = ledger.gaps
                    open_work = ledger.open_items()
                else:
                    bola_active = _selected_bola_assessment_active(
                        objective_spec, acc.build_state(), run_profile_ids
                    )
                    pending = _pending_bola_candidates(acc) if bola_active else ()
                    inventory_pending = (
                        inventory_gaps(acc.build_state(), declared=True)
                        if bola_active else ()
                    )
                    open_work = pending + tuple(
                        f"inventory:{worker_id}:{transaction_id}"
                        for _intent_id, worker_id, transaction_id, _url in inventory_pending
                    )
                progress_signature = open_work + tuple(
                    f"attempt:{intent.bola_candidate_id}:{intent.id}"
                    for prior in acc.decisions
                    for intent in prior.intents
                    if intent.bola_candidate_id
                    and any(summary.intent_id == intent.id for summary in acc.summaries)
                )
                can_replan = (
                    open_work
                    and state.bola_replans < max(
                        10, len(acc.bola_candidates) + len(inventory_pending)
                    )
                    and (
                        not state.last_bola_pending or progress_signature != state.last_bola_pending
                    )
                    and (constraints.max_rounds == 0 or round_index < constraints.max_rounds)
                    and constraints.max_total_intents - acc.intents_executed > 0
                    and work_step_limit - acc.steps_used > 1
                    and constraints.max_total_tool_calls - acc.tool_calls_used > 0
                    and not work_deadline.insufficient()
                )
                if can_replan:
                    state.bola_replans += 1
                    state.last_bola_pending = progress_signature
                    # A continue carries no proposed_outcome (planning.py keeps the same invariant).
                    acc.record_decision(replace(
                        decision, action=PlannerAction.CONTINUE, proposed_outcome=None,
                    ))
                    notify_state()
                    continue
                # ENH-02: one retry-only phase before the run goes to the Judge. The sweep
                # rounds and the round of the closing COMPLETE must fit in max_rounds, and the
                # budget must cover two planner rounds and one worker and still leave the
                # closing round one intent and one tool call (the loop stops before a planner
                # round without them), so a run that could complete here does not end on a
                # limit instead. A sweep round's budget fit keeps the same reserve.
                sweep_rounds = (
                    constraints.max_final_review_sweep_rounds
                    if lineage_mode and admission is not None and not state.sweep_latched else 0
                )
                if constraints.max_rounds:
                    sweep_rounds = min(sweep_rounds, constraints.max_rounds - round_index - 1)
                sweep_steps = work_step_limit - acc.steps_used - 2
                sweep_tools = constraints.max_total_tool_calls - acc.tool_calls_used - 1
                if (
                    sweep_rounds > 0 and admission is not None
                    and constraints.max_total_intents - acc.intents_executed > 1
                    and sweep_steps > 0 and sweep_tools > 0
                    and not work_deadline.insufficient()
                ):
                    open_retries = build_retry_ledger(
                        acc.decisions, acc.summaries,
                        max_per_reason=constraints.max_retries_per_reason,
                        max_per_target=constraints.max_retries_per_target,
                        assessed=assessed_verdicts(admission.round_input),
                        incomplete=acc.incomplete_work, **intent_caps,
                        superseded=superseded_sources(
                            acc.summaries, len(acc.findings), acc.superseded_finding_indexes(),
                        ),
                    )
                    # BLOCK 2 (ENH-02 review): the candidates, and the source IDs the start
                    # event names, are decided under the host's exclusion state as it is now,
                    # not the one the round was issued with: an ID excluded while the planner
                    # decided is neither a candidate nor emitted.
                    current = (
                        self._sweep_exclusion(admission.round_input.run_id)
                        if open_retries.entries else None
                    )
                    candidates = sweep_candidates(
                        open_retries, retry_projection(open_retries, admission.round_input),
                        build_sweep_facts(
                            open_retries, admission.round_input, acc.summaries,
                            remaining_steps=sweep_steps, remaining_tool_calls=sweep_tools,
                            profiles=run_profile_ids, excluded=current.excluded_identifier,
                        ),
                        excluded=current.excluded_identifier,
                    ) if current is not None else ()
                    if candidates:
                        state.sweep_latched = state.sweep_open = True
                        state.sweep_held_outcome = decision.proposed_outcome
                        state.sweep_rounds_total = state.sweep_rounds_left = sweep_rounds
                        # Not terminal: the outcome of the run is the COMPLETE after the sweep.
                        acc.record_decision(replace(
                            decision, action=PlannerAction.CONTINUE, proposed_outcome=None,
                        ))
                        emit(
                            EngineEventType.FINAL_REVIEW_SWEEP_STARTED,
                            round_index=round_index, rounds=sweep_rounds,
                            intent_ids=[item.request.source_intent_id for item in candidates],
                        )
                        notify_state()
                        continue
                requirement_errors = _requirement_gate_errors(objective_spec, acc, decision)
                if requirement_errors:
                    # Iter49 backstop: whatever planner produced it, a COMPLETE with an open or
                    # invalidly closed run requirement never completes the run. It is not
                    # recorded, so the closure history stays replayable.
                    end_sweep(SWEEP_END_STOPPED, round_index)
                    state.final_status = RunLifecycleStatus.FAILED
                    state.final_reason = EngineStopReason.PLANNER_ERROR
                    state.final_error = (
                        "planner completion refused: " + "; ".join(requirement_errors)
                    )
                    break
                acc.record_decision(decision)
                end_sweep(SWEEP_END_COMPLETED, round_index)
                state.final_status = RunLifecycleStatus.COMPLETED
                state.final_reason = EngineStopReason.PLANNER_COMPLETED
                state.planner_terminal_outcome = decision.proposed_outcome
                break
            if decision.action is PlannerAction.ABORT:
                acc.record_decision(decision)
                state.final_status = RunLifecycleStatus.FAILED
                state.final_reason = EngineStopReason.PLANNER_ABORTED
                state.final_error = decision.stop_reason or decision.summary
                break
            if state.permission_round_handled and (
                decision.permission_requests or decision.permission_intents
                or any(
                    not _independent_document(item)
                    or item.id in acc.skipped_intent_ids or item.id in acc.worker_artifacts
                    for item in decision.intents
                )
            ):
                # No second gate or reuse of a refused ID. The original skips and receipts
                # remain authoritative even if the planner repeats the entire batch.
                state.final_reason = EngineStopReason.PERMISSION_DENIED
                state.final_error = "permission request denied"
                break
            if sweep_round is None:
                # The planner continued outside the sweep: the COMPLETE that started it no
                # longer stands for the run.
                state.sweep_held_outcome = None

            blocked_routes = {
                candidate_id for candidate_id, count in
                candidate_route_mismatches(acc.build_state()).items()
                if count >= 2
            }
            blocked_intents = tuple(
                intent for intent in decision.intents
                if intent.bola_candidate_id in blocked_routes
            )
            if blocked_intents:
                active_intents = tuple(
                    intent for intent in decision.intents
                    if intent.bola_candidate_id not in blocked_routes
                )
                active_ids = {intent.id for intent in active_intents}
                requests = []
                request_intents = {}
                for index, request in enumerate(decision.permission_requests):
                    ids = tuple(
                        identifier
                        for identifier in decision.permission_intents.get(index, ())
                        if identifier in active_ids
                    )
                    if ids:
                        request_intents[len(requests)] = ids
                        requests.append(request)
                decision = replace(
                    decision, intents=active_intents,
                    permission_requests=tuple(requests),
                    permission_intents=request_intents,
                )
                for intent in blocked_intents:
                    acc.note_skipped(intent.id, round_index, "bola_candidate_route_mismatch")
                    acc.add_incomplete(
                        intent.id, round_index, "bola_candidate_route_mismatch",
                        "selected route had two successful verifications using different URLs",
                    )
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index, intent_id=intent.id,
                        reason="bola_candidate_route_mismatch",
                    )
                if not active_intents:
                    state.blocked_bola_decisions += 1
                    acc.record_decision(decision)
                    if state.blocked_bola_decisions >= 2:
                        # The engine ends the run because the only work left is blocked, so the
                        # planner completion it records is an incomplete one.
                        state.final_status = RunLifecycleStatus.COMPLETED
                        state.final_reason = EngineStopReason.PLANNER_COMPLETED
                        state.planner_terminal_outcome = "incomplete"
                        break
                    notify_state()
                    continue
            state.blocked_bola_decisions = 0

            if objective_spec.metadata.get("goal_kind") != "xss_execution":
                # Outside an XSS objective an unavailable xss_chain drops only its own intent;
                # the XSS review stop below stays reserved for goal_kind=xss_execution.
                decision, unavailable = without_unavailable_xss_chains(
                    decision, available_tools
                )
                for intent_id, detail in unavailable:
                    acc.note_skipped(intent_id, round_index, "xss_chain_unavailable")
                    acc.add_incomplete(intent_id, round_index, "xss_chain_unavailable", detail)
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index, intent_id=intent_id,
                        reason="xss_chain_unavailable",
                    )
                if unavailable and not decision.intents:
                    state.unavailable_xss_decisions += 1
                    acc.record_decision(decision)
                    notify_state()
                    if state.unavailable_xss_decisions >= 2:
                        # Only unschedulable XSS work is left; like a blocked BOLA decision,
                        # the run ends as an incomplete planner completion, not XSS review.
                        state.final_status = RunLifecycleStatus.COMPLETED
                        state.final_reason = EngineStopReason.PLANNER_COMPLETED
                        state.planner_terminal_outcome = "incomplete"
                        break
                    continue
                # Schedulable work remains: only consecutive unavailable-only decisions count,
                # as blocked_bola_decisions above.
                state.unavailable_xss_decisions = 0

            # Reject an XSS verifier that would be clipped below its complete evidence chain.
            # The preview precedes the permission gate so a one-GET or underbudget proposal
            # never asks the operator to approve work that cannot reach a verdict.
            preview = fit_intents_to_budget(
                decision.intents,
                remaining_intents=min(
                    constraints.max_total_intents - acc.intents_executed - acc.reserved_intents,
                    constraints.max_intents_per_round,
                ),
                remaining_steps=work_step_limit - acc.steps_used - acc.reserved_steps,
                remaining_tool_calls=(
                    constraints.max_total_tool_calls
                    - acc.tool_calls_used - acc.reserved_tool_calls
                ),
            )
            xss_issue = xss_workflow_issue(
                objective_spec, decision, fitted_intents=preview.kept,
                state=acc.build_state(), available_tools=available_tools,
            )
            if xss_issue is not None:
                if defer_xss_decision(decision, xss_issue, round_index):
                    continue
                break

            if admission is not None:
                # G1 (section 5.5): before the first permission gate call and before the branch
                # into permission recovery; every later permission step sees the reindexed
                # decision only.
                try:
                    decision, g1_rejections = lineage_ops.admit_round(
                        decision, admission, context_mode=constraints.context_mode,
                        expected_run_id=effective_run_id, round_index=round_index,
                    )
                except (LineageContractError, IntentContextConflict) as exc:
                    lineage_failed(exc)
                    break
                lineage_rejected(g1_rejections)
                if not decision.intents and (
                    g1_rejections or any(item.code is not None for item in admission.receipts)
                ):
                    # Rejected-only decision: the blocked-BOLA pattern, with its own counter.
                    acc.record_decision(replace(decision, intents=()))
                    state.rejected_only_decisions += 1
                    notify_state()
                    if state.rejected_only_decisions >= 2:
                        state.final_status = RunLifecycleStatus.COMPLETED
                        state.final_reason = EngineStopReason.PLANNER_COMPLETED
                        state.planner_terminal_outcome = "incomplete"
                        break
                    continue
                # The counter is updated once the whole decision's outcome is known: G2 may
                # still reject every fitted intent (section 5.5), so no reset here.
            elif any(item.prior_intent_refs for item in decision.intents):
                # Legacy mode never admits refs: the intent is skipped, nothing else changes.
                disabled = tuple(item for item in decision.intents if item.prior_intent_refs)
                decision = replace(
                    decision,
                    intents=tuple(item for item in decision.intents if not item.prior_intent_refs),
                )
                for item in disabled:
                    acc.note_skipped(item.id, round_index, "input_unavailable")
                    acc.add_incomplete(
                        item.id, round_index, "input_unavailable",
                        "prior_intent_ref:lineage_disabled",
                    )
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index, intent_id=item.id, reason="input_unavailable",
                    )

            round_retries: RetryLedger | None = None
            if lineage_mode or any(item.retry_of is not None for item in decision.intents):
                # ENH-01: the retry caps are enforced here for every planner, whatever its own
                # validation did, against the same assessed outcomes and disclosure projection
                # the planner was shown. A refused retry is skipped; nothing else changes.
                round_input = admission.round_input if admission is not None else None
                round_retries = build_retry_ledger(
                    acc.decisions, acc.summaries,
                    max_per_reason=constraints.max_retries_per_reason,
                    max_per_target=constraints.max_retries_per_target,
                    assessed=assessed_verdicts(round_input), incomplete=acc.incomplete_work,
                    **intent_caps,
                    superseded=superseded_sources(
                        acc.summaries, len(acc.findings), acc.superseded_finding_indexes(),
                    ),
                )
            refused_retries: tuple[tuple[str, Any], ...] = ()
            if round_retries is not None and (
                round_retries.entries or sweep_round is not None
                or any(item.retry_of is not None for item in decision.intents)
            ):
                retry_filter = without_rejected_retries(
                    decision, round_retries,
                    projection=(
                        retry_projection(round_retries, admission.round_input)
                        if admission is not None else None
                    ),
                    refuse_repeats=lineage_mode,
                    # ENH-02: a sweep round runs retries only; any other intent is skipped
                    # here, before the permission gate, like a refused retry.
                    retries_only=sweep_round is not None,
                )
                decision, refused_retries = retry_filter.decision, retry_filter.refused
                if refused_retries and admission is not None:
                    # BLOCK 4: the admission tracks requests by their ORIGINAL index; keep its
                    # map in step with the renumbered decision, and record the removal so the
                    # grant fence and G2 see the refused owners as gone.
                    admission.current_requests = tuple(
                        admission.current_requests[position]
                        for position in retry_filter.kept_requests
                    )
                    admission.note_removed(
                        (intent_id for intent_id, _ in refused_retries), "retry_of",
                    )
                for intent_id, code in refused_retries:
                    acc.note_skipped(intent_id, round_index, "input_unavailable")
                    acc.add_incomplete(
                        intent_id, round_index, "input_unavailable", retry_skip_detail(code),
                    )
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index, intent_id=intent_id,
                        reason="input_unavailable",
                    )
                if refused_retries and not decision.intents:
                    # Only refused retries were proposed. Like an unavailable XSS chain, one
                    # such round is planner feedback; a second in a row ends the run as an
                    # incomplete planner completion instead of a planner error. In the final
                    # REVIEW sweep it also ends the phase: the planner has no retry to offer.
                    state.refused_retry_decisions += 1
                    acc.record_decision(decision)
                    end_sweep(SWEEP_END_REFUSED, round_index)
                    notify_state()
                    if state.refused_retry_decisions >= 2:
                        state.final_status = RunLifecycleStatus.COMPLETED
                        state.final_reason = EngineStopReason.PLANNER_COMPLETED
                        state.planner_terminal_outcome = "incomplete"
                        break
                    continue
            # A post-fit refusal (below) of every fitted intent continues this streak.
            refused_retry_streak = state.refused_retry_decisions
            state.refused_retry_decisions = 0

            review_stopped = False
            gate_already_handled = False
            by_intent = {item.id: item for item in decision.intents}
            bola_permission_groups: dict[str, list[int]] = {}
            if (
                len(decision.permission_requests) > 1
                and any(
                    item.profile_id == "bola_idor" and item.bola_candidate_id
                    for item in decision.intents
                )
                and set(decision.permission_intents)
                == set(range(len(decision.permission_requests)))
                and all(
                    len(ids) == 1 and ids[0] in by_intent
                    for ids in decision.permission_intents.values()
                )
            ):
                for index, ids in decision.permission_intents.items():
                    bola_permission_groups.setdefault(ids[0], []).append(index)
            route_owners: dict[tuple[str, str, str], str] = {}
            overlapping_bola_grants = False
            for intent_id, indices in bola_permission_groups.items():
                for index in indices:
                    request = decision.permission_requests[index]
                    key = (request["tool"], request["method"], request["url"])
                    if key in route_owners and route_owners[key] != intent_id:
                        overlapping_bola_grants = True
                    route_owners[key] = intent_id
            if len(bola_permission_groups) > 1 and not overlapping_bola_grants:
                gate_already_handled = True
                approved_indices: set[int] = set()
                denied_ids: set[str] = set()
                for intent_id, indices in bola_permission_groups.items():
                    subset = tuple(decision.permission_requests[index] for index in indices)
                    mapping = {local: (intent_id,) for local in range(len(subset))}
                    permitted, diagnostic, review_stopped = self._initial_permission(
                        subset, work_deadline, token, mapping
                    )
                    if review_stopped or token.is_cancelled():
                        break
                    emit(
                        EngineEventType.PERMISSION_DECISION,
                        round_index=round_index,
                        request_hash=_permission_digest(subset),
                        approved=permitted,
                        intent_id=intent_id,
                        **diagnostic,
                    )
                    if permitted:
                        approved_indices.update(indices)
                        if admission is not None:
                            admission.note_granted(
                                subset, tuple(admission.original_index(i) for i in indices),
                            )
                    else:
                        denied_ids.add(intent_id)
                if not review_stopped and not token.is_cancelled() and denied_ids:
                    changed = True
                    while changed:
                        prior = len(denied_ids)
                        denied_ids.update(
                            item.id for item in decision.intents
                            if any(dep in denied_ids for dep in item.depends_on)
                        )
                        changed = len(denied_ids) != prior
                    for item in decision.intents:
                        if item.id in denied_ids:
                            acc.note_skipped(item.id, round_index, "permission_denied")
                            acc.add_incomplete(
                                item.id, round_index, "permission_denied",
                                "candidate-specific HTTP approval declined",
                            )
                            emit(
                                EngineEventType.INTENT_SKIPPED,
                                round_index=round_index, intent_id=item.id,
                                reason="permission_denied",
                            )
                    retained_requests = []
                    retained_mapping = {}
                    for index in sorted(approved_indices):
                        intent_id = decision.permission_intents[index][0]
                        if intent_id not in denied_ids:
                            retained_mapping[len(retained_requests)] = (intent_id,)
                            retained_requests.append(decision.permission_requests[index])
                    decision = replace(
                        decision,
                        intents=tuple(item for item in decision.intents
                                      if item.id not in denied_ids),
                        permission_requests=tuple(retained_requests),
                        permission_intents=retained_mapping,
                    )
                    if not decision.intents:
                        acc.record_decision(decision)
                        notify_state()
                        if admission is not None:
                            # Denied, not rejected-only: the decision's outcome is known.
                            state.rejected_only_decisions = 0
                        continue
            if decision.permission_requests and not gate_already_handled:
                permitted, diagnostic, review_stopped = self._initial_permission(
                    decision.permission_requests, work_deadline, token,
                    decision.permission_intents,
                )
                if permitted and not review_stopped and admission is not None:
                    admission.note_granted(
                        tuple(decision.permission_requests), admission.current_requests,
                    )
                if permitted is not None:
                    if (
                        not permitted
                        and "request_index" not in diagnostic
                        and "revision_not_started_reason" not in diagnostic
                        and len(decision.permission_requests) == 1
                        and diagnostic.get("reason_code") in {"gate_denied", "request_revision"}
                    ):
                        diagnostic["request_index"] = 0
                    denial_event = emit(
                        EngineEventType.PERMISSION_DECISION,
                        round_index=round_index,
                        request_hash=_permission_digest(decision.permission_requests),
                        approved=permitted,
                        **diagnostic,
                    )
                if review_stopped or token.is_cancelled():
                    events.permission_review = {
                        "phase": "initial",
                        "reason_code": "cancelled" if token.is_cancelled() else "deadline_exceeded",
                        "revision_status": "not_started",
                    }
                if token.is_cancelled():
                    acc.record_decision(replace(decision, intents=()))
                    for pending in decision.intents:
                        acc.note_skipped(pending.id, round_index, "cancelled")
                        acc.add_incomplete(pending.id, round_index, "cancelled")
                        emit(
                            EngineEventType.INTENT_SKIPPED,
                            round_index=round_index,
                            intent_id=pending.id,
                            reason="cancelled",
                        )
                    handle_cancel()
                    break
                if permitted is False:
                    state.permission_round_handled = True
                    events.permission_review = {
                        **diagnostic, "phase": "initial", "revision_status": "not_started",
                    }
                    (
                        state.final_status, state.final_reason, state.final_error,
                    ) = self._handle_permission_denial(
                        decision=decision,
                        spec=objective_spec,
                        acc=acc,
                        run_id=effective_run_id,
                        round_index=round_index,
                        denial_seq=denial_event.seq,
                        diagnostic=events.permission_review,
                        work_deadline=work_deadline,
                        work_step_limit=work_step_limit,
                        token=token,
                        emit=emit,
                        state_lock=events.state_lock,
                        notify_state=notify_state,
                        permission_window=permission_window,
                        admission=admission,
                        retry_ledger=round_retries,
                        closing_reserve=1 if sweep_round is not None else 0,
                        **(
                            {
                                "pause_gate": pause_control,
                                "pause_adjusted_remaining": pause.pause_adjusted_remaining,
                                "worker_checkpoint": partial(
                                    pause.worker_pause_checkpoint, round_index
                                ),
                            }
                            if pause_control is not None else {}
                        ),
                    )
                    notify_state()
                    if (
                        state.final_status is RunLifecycleStatus.COMPLETED
                        and state.final_reason is EngineStopReason.PERMISSION_DENIED
                        and sweep_round is None and not constraints.planner_tools
                        and (not constraints.max_rounds or round_index < constraints.max_rounds)
                        and any(
                            _independent_document(item)
                            and artifact_clean(acc.worker_artifacts.get(item.id))
                            for item in decision.intents
                        )
                    ):
                        # Re-enter the ordinary budget/deadline checks. The next decision
                        # can close the plan or request further independent documents.
                        state.final_reason = EngineStopReason.MAX_ROUNDS
                        state.final_error = ""
                        continue
                    break

            if review_stopped or (decision.intents and work_deadline.insufficient()):
                # The decision arrived (just) too late to start any worker: keep it for the
                # record but schedule nothing.
                acc.record_decision(replace(decision, intents=()))
                for pending in decision.intents:
                    acc.note_skipped(pending.id, round_index, "timeout")
                    acc.add_incomplete(pending.id, round_index, "timeout", "no time left to start")
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index,
                        intent_id=pending.id,
                        reason="timeout",
                    )
                state.final_reason = EngineStopReason.DEADLINE_EXCEEDED
                state.final_error = f"time budget exhausted after planner round {round_index}"
                notify_state()
                break

            post_rem_intents = (
                constraints.max_total_intents - acc.intents_executed - acc.reserved_intents
            )
            post_rem_steps = work_step_limit - acc.steps_used - acc.reserved_steps
            post_rem_tools = (
                constraints.max_total_tool_calls - acc.tool_calls_used - acc.reserved_tool_calls
            )
            planned_intents = len(decision.intents)
            if planned_intents == 0:
                acc.record_decision(replace(decision, intents=()))
                state.final_status = RunLifecycleStatus.FAILED
                state.final_reason = EngineStopReason.PLANNER_ERROR
                state.final_error = "planner continue decision scheduled no intents"
                break

            # Intent COUNT is fitted too: first N within the per-round cap / remaining intents.
            # A sweep round keeps one intent, step and tool call for the closing round (BLOCK 3
            # of the ENH-02 review): a retry may not spend what the planner's COMPLETE needs.
            sweep_reserve = 1 if sweep_round is not None else 0
            fit = fit_intents_to_budget(
                decision.intents,
                remaining_intents=max(0, min(
                    post_rem_intents - sweep_reserve, constraints.max_intents_per_round,
                )),
                remaining_steps=max(0, post_rem_steps - sweep_reserve),
                remaining_tool_calls=max(0, post_rem_tools - sweep_reserve),
            )
            clamped_retries: tuple[tuple[str, RetryRejection], ...] = (
                unchanged_retries(fit.kept, round_retries) if round_retries is not None else ()
            )
            if clamped_retries:
                # BLOCK 1 (ENH-02 review): a kept intent that depends on a refused retry could
                # never start; it is refused with it, and its grant fenced below. A dependent
                # the fit already dropped stays a budget drop, but its grants are fenced with
                # the refused retries' (a28a603 re-review).
                refused_ids = {intent_id for intent_id, _ in clamped_retries}
                kept_ids = {item.id for item in fit.kept}
                closure = dependents_of((*fit.kept, *fit.dropped), refused_ids)
                clamped_retries = (*clamped_retries, *(
                    (intent_id, RetryRejection.DEPENDENCY_REFUSED)
                    for intent_id in closure if intent_id in kept_ids
                ))
                dropped_dependents = {
                    intent_id for intent_id in closure if intent_id not in kept_ids
                }
                # BLOCK 3: the fit may clamp a retry's larger budget back to its source's. A
                # retry that, as the worker would receive it, changes nothing is refused like
                # one the planner proposed unchanged; its slot spends nothing.
                gone_retries = {intent_id for intent_id, _ in clamped_retries}
                retry_fenced: dict[str, list[list[int]]] = {}
                if admission is not None:
                    admission.note_removed(gone_retries, "retry_of")
                    # What the fit dropped is removed first, so a grant a refused retry shares
                    # only with a budget-dropped intent is withdrawn too (re-review edge 5).
                    admission.note_removed((item.id for item in fit.dropped), "budget")
                    # Re-review edge case 5: the permission gate already granted these
                    # intents' requests; withdraw every grant only they and dropped intents
                    # owned.
                    try:
                        withdrawn = admission.fence_grants_of(
                            self._grant_fence, gone_retries | dropped_dependents,
                        )
                    except LineageContractError as exc:
                        lineage_failed(exc)
                        break
                    for index, withdrawal in withdrawn:
                        for owner in admission.owners.get(index, ()):
                            if owner in gone_retries:
                                retry_fenced.setdefault(owner, []).append([
                                    admission.fence_positions[index],
                                    withdrawal.withdrawn_calls, withdrawal.used_calls,
                                ])
                for intent_id, code in clamped_retries:
                    acc.note_skipped(intent_id, round_index, "input_unavailable")
                    acc.add_incomplete(
                        intent_id, round_index, "input_unavailable", retry_skip_detail(code),
                    )
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index, intent_id=intent_id,
                        reason="input_unavailable",
                        **(
                            {"permission_fenced": retry_fenced[intent_id]}
                            if intent_id in retry_fenced else {}
                        ),
                    )
                emptied_by_retries = bool(fit.kept) and all(
                    item.id in gone_retries for item in fit.kept
                )
                fit = replace(
                    fit,
                    kept=tuple(item for item in fit.kept if item.id not in gone_retries),
                    clamped=tuple(c for c in fit.clamped if c.intent_id not in gone_retries),
                )
                decision = replace(
                    decision,
                    intents=tuple(item for item in decision.intents
                                  if item.id not in gone_retries),
                )
                if emptied_by_retries:
                    # Mythos F5: what the fit dropped is still recorded as dropped for budget,
                    # as on the main path below.
                    if admission is not None:
                        admission.note_removed((item.id for item in fit.dropped), "budget")
                    for dropped in fit.dropped:
                        acc.note_skipped(dropped.id, round_index, "budget")
                        acc.add_incomplete(
                            dropped.id, round_index, "budget", "dropped to fit budget",
                        )
                        emit(
                            EngineEventType.INTENT_SKIPPED,
                            round_index=round_index, intent_id=dropped.id, reason="budget",
                        )
                    state.refused_retry_decisions = refused_retry_streak + 1
                    acc.record_decision(replace(decision, intents=()))
                    end_sweep(SWEEP_END_REFUSED, round_index)
                    notify_state()
                    if state.refused_retry_decisions >= 2:
                        state.final_status = RunLifecycleStatus.COMPLETED
                        state.final_reason = EngineStopReason.PLANNER_COMPLETED
                        state.planner_terminal_outcome = "incomplete"
                        break
                    continue
            g2_emptied = False
            if admission is not None:
                # G2 (section 5.5): after the fit, before xss_workflow_issue and `effective`,
                # under a fresh exclusion state; then the grant fence.
                admission.note_removed((item.id for item in fit.dropped), "budget")
                try:
                    g2_kept, g2_rejections = admission.recheck_batch(fit.kept, lineage_host)
                    g2_fenced = admission.fence_orphaned_grants(self._grant_fence)
                except (LineageContractError, IntentContextConflict) as exc:
                    lineage_failed(exc)
                    break
                lineage_rejected(g2_rejections, g2_fenced)
                if g2_rejections:
                    gone = admission.lineage_removed()
                    # The recorded decision projects every suppressed owner to its receipt
                    # placeholder (unaffected owners as they are): recorded after G2, it is past
                    # the I15 exception for earlier records.
                    decision = replace(
                        decision,
                        intents=tuple(item for item in decision.intents if item.id not in gone),
                        permission_intents={
                            index: tuple(admission.public_id(owner) for owner in owners)
                            for index, owners in decision.permission_intents.items()
                        },
                    )
                    g2_emptied = bool(fit.kept) and not g2_kept
                    # The public fit: clamp records only for intents G2 kept, so no removed
                    # (possibly suppressed) ID reaches PLANNER_DECISION_ADJUSTED.
                    kept_ids = {item.id for item in g2_kept}
                    fit = replace(
                        fit, kept=g2_kept,
                        clamped=tuple(c for c in fit.clamped if c.intent_id in kept_ids),
                    )
                if not g2_emptied:
                    # The whole decision (G1 and G2) left work: not rejected-only.
                    state.rejected_only_decisions = 0
            xss_issue = xss_workflow_issue(
                objective_spec, decision, fitted_intents=fit.kept,
                state=acc.build_state(), available_tools=available_tools,
            )
            if xss_issue is not None:
                if defer_xss_decision(decision, xss_issue, round_index):
                    continue
                break
            effective = replace(decision, intents=fit.kept)
            acc.record_decision(effective)
            if fit.adjusted:
                emit(
                    EngineEventType.PLANNER_DECISION_ADJUSTED,
                    round_index=round_index,
                    remaining={
                        "intents": post_rem_intents,
                        "steps": post_rem_steps,
                        "tool_calls": post_rem_tools,
                    },
                    original_intents=[_intent_budget(i) for i in decision.intents],
                    effective_intents=[_intent_budget(i) for i in fit.kept],
                    kept_ids=[i.id for i in fit.kept],
                    dropped_ids=[
                        admission.public_id(i.id) if admission is not None else i.id
                        for i in fit.dropped
                    ],
                    clamped_ids=[c.intent_id for c in fit.clamped],
                    clamps=list(fit.clamped),
                )
                for dropped in fit.dropped:
                    acc.note_skipped(dropped.id, round_index, "budget")
                    acc.add_incomplete(dropped.id, round_index, "budget", "dropped to fit budget")
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index,
                        intent_id=dropped.id,
                        reason="budget",
                    )
            if g2_emptied:
                # Main-path G2 rejected every fitted intent: the rejected-only branch, not the
                # budget stop. `effective` was recorded once above, with no intents.
                state.rejected_only_decisions += 1
                notify_state()
                if state.rejected_only_decisions >= 2:
                    state.final_status = RunLifecycleStatus.COMPLETED
                    state.final_reason = EngineStopReason.PLANNER_COMPLETED
                    state.planner_terminal_outcome = "incomplete"
                    break
                continue
            if not fit.kept and sweep_round is not None and post_rem_intents > 0:
                # Nothing of the sweep round fits beside the closing round's reserve: the sweep
                # ends and the planner is asked once more (its COMPLETE is the run's outcome).
                # The run goes on, so a grant the gate gave only to dropped intents is withdrawn
                # (they were recorded as removed for budget above).
                if admission is not None:
                    try:
                        admission.fence_grants_of(
                            self._grant_fence, (item.id for item in fit.dropped),
                        )
                    except LineageContractError as exc:
                        lineage_failed(exc)
                        break
                end_sweep(SWEEP_END_REFUSED, round_index)
                notify_state()
                continue
            if not fit.kept:
                state.final_status = RunLifecycleStatus.COMPLETED
                if post_rem_intents < 1:
                    state.final_reason = EngineStopReason.MAX_TOTAL_INTENTS
                elif post_rem_steps < 1:
                    state.final_reason = EngineStopReason.MAX_TOTAL_STEPS
                else:
                    state.final_reason = EngineStopReason.MAX_TOTAL_TOOL_CALLS
                notify_state()
                break

            planned_intents = len(fit.kept)
            planned_steps = sum(item.max_steps for item in fit.kept)
            planned_tools = sum(item.max_tool_calls for item in fit.kept)
            if admission is not None:
                try:
                    admission.mark_dispatched((item.id for item in fit.kept), admission.gate_epoch)
                except (LineageContractError, IntentContextConflict) as exc:
                    lineage_failed(exc)
                    break
            acc.reserve(planned_intents, planned_steps, planned_tools)
            worker_intents = _with_approved_http_scope(fit.kept, decision)
            ordered = any(item.depends_on or item.inputs for item in worker_intents)
            execute_round = (
                self._execute_ordered_round_intents if ordered else self._execute_round_intents
            )
            round_kwargs = dict(
                acc=acc,
                intents=worker_intents,
                run_id=effective_run_id,
                round_index=round_index,
                max_concurrency=constraints.max_concurrency,
                stop_on_worker_failure=constraints.stop_on_worker_failure,
                token=token,
                emit=emit,
                state_lock=events.state_lock,
                notify_state=notify_state,
                deadline=work_deadline,
            )
            if pause_control is not None:
                # Only a pausable run passes these, so engines/test doubles without them work.
                round_kwargs["pause_gate"] = pause_control
                round_kwargs["pause_adjusted_remaining"] = pause.pause_adjusted_remaining
                round_kwargs["worker_checkpoint"] = partial(
                    pause.worker_pause_checkpoint, round_index
                )
            if ordered:
                round_kwargs["spec"] = objective_spec
                if admission is not None:
                    round_kwargs["lineage_blocks"] = admission.blocks
            else:
                round_kwargs["required_work"] = objective_spec.required_work
                if objective_spec.core_compat:
                    round_kwargs["core_compat"] = True
                known_secrets = (
                    self._model_capture.keys if self._model_capture is not None else ()
                )
                if admission is None:
                    round_kwargs["prerequisite_outputs"] = {
                        item.id: _prerequisite_outputs_for(item, acc, known_secrets=known_secrets)
                        for item in worker_intents
                        if item.discovery_ids
                    }
                else:
                    # Every path delivers `admission.checked[id].blocks` after its own blocks.
                    round_kwargs["prerequisite_outputs"] = {
                        item.id: merge_prerequisites(
                            _prerequisite_outputs_for(item, acc, known_secrets=known_secrets)
                            if item.discovery_ids else (),
                            admission.blocks(item.id),
                        )
                        for item in worker_intents
                        if item.discovery_ids or admission.blocks(item.id)
                    }
            # Workers see the cancellation (if any) and skip their intents as cancelled.
            pause.pause_checkpoint(round_index, "before_intent_dispatch")
            round_outcome = execute_round(**round_kwargs)

            if capture_failed():
                break
            if token.is_cancelled():
                handle_cancel()
                notify_state()
                break

            if round_outcome.worker_failed:
                state.final_status = RunLifecycleStatus.FAILED
                state.final_reason = EngineStopReason.WORKER_FAILED
                state.final_error = round_outcome.failure_detail
                notify_state()
                break

            if round_outcome.timed_out:
                state.final_reason = EngineStopReason.DEADLINE_EXCEEDED
                state.final_error = f"time budget exhausted during round {round_index}"
                notify_state()
                break

            if (
                objective_spec.metadata.get("goal_kind") == "xss_execution"
                and len(objective_spec.criteria.rules) == 1
                and objective_spec.criteria.rules[0].producer == "xss_verifier"
                and verified_xss_rows(
                    effective_run_id, acc.worker_artifacts, acc.snapshots
                )
            ):
                state.final_status = RunLifecycleStatus.COMPLETED
                state.final_reason = EngineStopReason.VERIFIED_GOAL_ACHIEVED
                notify_state()
                break

            recent_inventory_summaries = [
                summary
                for summary in acc.summaries
                if summary.round_index in {round_index - 1, round_index}
            ]
            if (
                _selected_bola_assessment_active(
                    objective_spec, acc.build_state(), run_profile_ids
                )
                and not round_outcome.progressed
                and not _pending_bola_candidates(acc)
                and {summary.round_index for summary in recent_inventory_summaries}
                == {round_index - 1, round_index}
                and all(
                    summary.bola_inventory_secret_blocked and not summary.progressed
                    for summary in recent_inventory_summaries
                )
            ):
                acc.add_incomplete(
                    "bola-inventory", round_index, "bola_inventory_secret_blocked",
                    "Two consecutive API inventories lacked complete run-wide secret coverage; "
                    "further route disclosure is blocked",
                )
                state.final_status = RunLifecycleStatus.COMPLETED
                state.final_reason = EngineStopReason.NO_PROGRESS
                notify_state()
                break

            if round_outcome.progressed:
                acc.no_progress_rounds = 0
                acc.last_no_progress_candidates = None
            else:
                candidate_key = _round_candidate_key(fit.kept)
                round_summaries = tuple(
                    summary for summary in acc.summaries
                    if summary.round_index == round_index
                )
                xss_without_tool_evidence = (
                    (
                        objective_spec.metadata.get("scan_profiles") == "xss_proof"
                        or objective_spec.metadata.get("goal_kind") == "xss_execution"
                        or any(item.profile_id == "xss_proof" for item in fit.kept)
                    )
                    and bool(round_summaries)
                    and all(
                        summary.tool_calls == 0
                        and not summary.tool_activities
                        and not summary.transaction_ids
                        for summary in round_summaries
                    )
                )
                if xss_without_tool_evidence or candidate_key == acc.last_no_progress_candidates:
                    # A zero-tool XSS round cannot become a new candidate merely because
                    # the planner rewrote the intent name or instructions.
                    acc.no_progress_rounds += 1
                else:
                    # A different candidate is a fallback, not another strike
                    # against the previous candidate.  Keep the first failed
                    # attempt visible while allowing the planner to switch.
                    acc.no_progress_rounds = 1
                    acc.last_no_progress_candidates = candidate_key
                if acc.no_progress_rounds >= constraints.max_no_progress_rounds:
                    state.final_status = RunLifecycleStatus.COMPLETED
                    state.final_reason = EngineStopReason.NO_PROGRESS
                    notify_state()
                    break

            notify_state()

        _DISPATCH_RECORDER.set(None)
        if checkpoint is not None:
            # Call site 4: the store ends at loop exit, before finalization can call the planner.
            checkpoint.close(CloseReason.LOOP_EXIT)
            checkpoint.finish_close()
        if lineage_archive is not None and (acc.decisions or acc.summaries):
            try:
                lineage_archive.checkpoint_state(acc.build_state())
            except Exception as exc:
                import logging

                self.last_lineage_archive_error = f"checkpoint_exit: {exc}"
                logging.getLogger(__name__).warning(
                    "lineage archive final checkpoint failed for run %s: %s", acc.run_id, exc
                )
        # A sweep the loop left open: its last round ran (max_rounds reached) or the run
        # stopped inside it.
        end_sweep(
            SWEEP_END_ROUNDS
            if state.sweep_rounds_left == 0 and state.final_reason is EngineStopReason.MAX_ROUNDS
            else SWEEP_END_STOPPED,
            acc.round_index,
        )
        if (
            objective_spec.core_compat and state.sweep_held_outcome is not None
            and _core_compat_open_proposals(acc)
        ):
            # Iter51: a proposal that arrived during the sweep was never reviewed, so the
            # COMPLETE that opened the sweep no longer stands; the run keeps its limit stop.
            state.sweep_held_outcome = None
        physical_stop_reason = restore_sweep_outcome(state)
        if pause_control is not None:
            # Finalization and settlement have begun: later pause requests are refused.
            pause_control.wake()
        if (
            checkpoint is not None and checkpoint.loop_exit_check()
            and state.final_status is RunLifecycleStatus.COMPLETED
        ):
            # ENH-06 loop-exit check (3.5): a close recorded nowhere stops a run that would go
            # on to the synthesis; the check below settles it CANCELLED without a planner call.
            token.cancel(CANCEL_CLOSE_UNRECORDED)
        if not capture_failed() and token.is_cancelled():
            handle_cancel()  # cancel requested after the loop ended: no synthesis, settle CANCELLED
        coverage_ledger: BolaLedger | None = None
        if coverage_scope is None:
            _record_bola_omissions(
                acc, objective_spec, acc.round_index, state.final_reason.value, run_profile_ids
            )
        else:
            # The legacy candidate-level gate is not consulted for a declared run: it knows no
            # scope and would count an out-of-scope POST lead as unfinished.
            coverage_ledger = _coverage_ledger(acc, coverage_scope)
            _record_coverage_open(acc, coverage_ledger, acc.round_index, state.final_reason.value)
        sqli_ledger: SqliLedger | None = None
        if sqli_declared_scope is not None:
            sqli_ledger = _sqli_ledger(acc, sqli_declared_scope, objective_spec)
            _record_coverage_open(
                acc, sqli_ledger, acc.round_index, state.final_reason.value, SQLI_CHECK
            )
        return finalize_run(
            state=state,
            physical_stop_reason=physical_stop_reason,
            acc=acc,
            objective_spec=objective_spec,
            effective_run_id=effective_run_id,
            token=token,
            events=events,
            permission_window=permission_window,
            publish_result=publish_result,
            settlement_store=settlement_store,
            synthesize=self._finalize_synthesis,
            timestamp=self._timestamp,
            monotonic=self._monotonic,
            capture_failed=capture_failed,
            capture_keys=self._capture_keys,
            handle_cancel=handle_cancel,
            sweep_exclusion=self._sweep_exclusion,
            lineage_store=lineage_store,
            lineage_ops=lineage_ops,
            lineage_host=lineage_host,
            lineage_origins=lineage_origins,
            assurance_policy=self._assurance_policy,
            contract_runner=self._contract_runner,
            checklist=self._checklist,
            coverage_receipts=partial(
                _coverage_receipts, objective_spec, coverage_ledger, sqli_ledger
            ),
            coverage_settlement=partial(
                _coverage_settlement, objective_spec, run_profile_ids, coverage_ledger, sqli_ledger,
            ),
        )

    def _sweep_exclusion(self, run_id: str) -> ExclusionState | None:
        """The host's exclusion state as it is now, for the final REVIEW sweep trigger (ENH-02
        review BLOCK 2); None when the host gives no valid state for the run, so no sweep
        starts and the planner's COMPLETE stands (fail closed: nothing is emitted)."""
        host = self._lineage_host
        if host is None:
            return None
        try:
            state = host.exclusion_state(run_id)
        except Exception:  # noqa: BLE001 - any host failure only withholds the sweep
            return None
        if not isinstance(state, ExclusionState) or state.run_id != run_id:
            return None
        return state

    def _intent_can_use(self, item: IntentTask, tool_name: str) -> bool:
        """Whether a mapped intent's worker would hold `tool_name` (permission recovery).

        The planner never selects tools, so a mapped intent must use tools (max_tool_calls >
        0) and its effective tools (harness-stamped narrowing, else the profile's tools in
        this registry) must contain the request's tool. Without a planner snapshot/catalog,
        legacy stamped tools still decide; otherwise the mapping is accepted.
        """
        if item.max_tool_calls <= 0:
            return False
        if item.xss_chain and item.xss_chain not in CHAIN_TOOLS:
            # An unknown chain is never dispatched (chain_worker_tools fails closed).
            return False
        snapshot = getattr(self._planner, "snapshot", None)
        catalog = getattr(self._planner, "catalog", None)
        if snapshot is not None and catalog is not None and hasattr(catalog, "names"):
            profile = snapshot.profiles.get(item.profile_id)
            return tool_name in effective_tools(
                profile, chain_worker_tools(item.xss_chain, item.tools), catalog.names(),
            )
        tools = chain_worker_tools(item.xss_chain, item.tools)
        return tool_name in tools if tools else True

    def _handle_permission_denial(
        self,
        *,
        decision: PlannerDecision,
        spec: ObjectiveSpec,
        acc: _RunAccumulator,
        run_id: str,
        round_index: int,
        denial_seq: int,
        diagnostic: dict[str, Any],
        work_deadline: Deadline,
        work_step_limit: int,
        token: CancellationToken,
        emit: Callable[..., EngineEvent],
        state_lock: Lock,
        notify_state: Callable[[], None],
        permission_window: PermissionWindow | None,
        admission: RoundAdmission | None = None,
        retry_ledger: RetryLedger | None = None,
        closing_reserve: int = 0,
        pause_gate: PauseControl | None = None,
        pause_adjusted_remaining: Callable[[Deadline], float | None] | None = None,
        worker_checkpoint: Callable[[IntentTask], WorkerPauseCheckpoint | None] | None = None,
    ) -> tuple[RunLifecycleStatus, EngineStopReason, str]:
        """One original round: independent pinned work, one revision, then original dependents.

        `retry_ledger` is the round's ENH-01 ledger: every wave applies the same post-fit
        retry check as the ordinary approval path (`unchanged_retries`), so a retry the fit
        left below its request's hint floor is refused, its dependents with it, and their
        grants fenced (ENH-02 review BLOCK 4). `closing_reserve` is the final REVIEW sweep's
        reserve for the closing round (1 in a sweep round): every wave's fit leaves that many
        intents, steps and tool calls unspent, as the ordinary path does."""
        acc.record_decision(decision)
        # A LineageFault at a recovery G2 ends the run with the fixed text (section 5.5).
        lineage_error: list[str] = []
        by_id = {item.id: item for item in decision.intents}
        mapping = decision.permission_intents
        valid_mapping = set(mapping) == set(range(len(decision.permission_requests))) and all(
            ids
            and all(
                identifier in by_id
                and self._intent_can_use(
                    by_id[identifier], decision.permission_requests[index]["tool"]
                )
                for identifier in ids
            )
            for index, ids in mapping.items()
        )
        directly_denied = (
            {identifier for ids in mapping.values() for identifier in ids}
            if valid_mapping
            else {item.id for item in decision.intents if item.max_tool_calls > 0}
        )
        blocked = directly_denied.copy()
        changed = True
        while changed:
            previous = len(blocked)
            blocked.update(
                item.id
                for item in decision.intents
                if any(dep in blocked for dep in item.depends_on)
            )
            changed = len(blocked) != previous
        skipped: set[str] = set()
        scheduled: set[str] = set()

        def skip(item: IntentTask, reason: str, detail: str = "", **data: Any) -> None:
            if item.id in skipped or item.id in scheduled:
                return
            skipped.add(item.id)
            acc.note_skipped(item.id, round_index, reason)
            acc.add_incomplete(item.id, round_index, reason, *((detail,) if detail else ()))
            emit(
                EngineEventType.INTENT_SKIPPED,
                round_index=round_index,
                intent_id=item.id,
                reason=reason,
                **data,
            )

        def refuse_unchanged_retries(kept: tuple[IntentTask, ...]) -> tuple[IntentTask, ...] | None:
            """The post-fit retry check of the ordinary path; None after a LineageFault."""
            if retry_ledger is None:
                return kept
            refused: list[tuple[str, RetryRejection]] = list(unchanged_retries(kept, retry_ledger))
            if not refused:
                return kept
            refused.extend(
                (intent_id, RetryRejection.DEPENDENCY_REFUSED)
                for intent_id in dependents_of(
                    decision.intents, (intent_id for intent_id, _ in refused),
                )
                if intent_id not in skipped and intent_id not in scheduled
            )
            gone = {intent_id for intent_id, _ in refused}
            fenced: dict[str, list[list[int]]] = {}
            if admission is not None:
                admission.note_removed(gone, "retry_of")
                try:
                    withdrawn = admission.fence_grants_of(self._grant_fence, gone)
                except LineageContractError as exc:
                    lineage_abort(exc)
                    return None
                for index, withdrawal in withdrawn:
                    for owner in admission.owners.get(index, ()):
                        if owner in gone:
                            fenced.setdefault(owner, []).append([
                                admission.fence_positions[index],
                                withdrawal.withdrawn_calls, withdrawal.used_calls,
                            ])
            for intent_id, code in refused:
                skip(
                    by_id[intent_id], "input_unavailable", retry_skip_detail(code),
                    **({"permission_fenced": fenced[intent_id]} if intent_id in fenced else {}),
                )
            return tuple(item for item in kept if item.id not in gone)

        def completed(identifier: str) -> bool:
            return artifact_clean(acc.worker_artifacts.get(identifier))

        def unmet(identifier: str) -> str:
            # depends_on readiness: a completed producer that recovered from a tool error
            # still counts (BUG-15); `completed` stays the recovery-completion check.
            return dependency_unmet_reason(acc.worker_artifacts.get(identifier))

        def lineage_gate(
            items: tuple[IntentTask, ...],
        ) -> tuple[IntentTask, ...] | None:
            """Recovery G2 steps 2 and 3; None after a LineageFault (the run then ends)."""
            assert admission is not None
            try:
                kept, rejections = admission.recheck_batch(items, self._lineage_host)
                fenced = admission.fence_orphaned_grants(self._grant_fence)
            except (LineageContractError, IntentContextConflict) as exc:
                lineage_abort(exc)
                return None
            _emit_lineage_rejections(
                acc, emit, admission, round_index, rejections, fenced, skipped,
            )
            return kept

        def lineage_abort(exc: BaseException) -> None:
            assert admission is not None
            _abort_lineage_round(
                acc, emit, admission, round_index, self._grant_fence, skipped,
            )
            lineage_error.append(LINEAGE_UNAVAILABLE + fault_name(exc))

        def drop_removed(items: list[IntentTask] | tuple[IntentTask, ...]) -> list[IntentTask]:
            if admission is None:
                return list(items)
            for item in items:
                if item.id in admission.removed:
                    skip(item, "input_unavailable")
            return [item for item in items if item.id not in admission.removed]

        def inputs_ready(item: IntentTask) -> bool:
            expected = {"document_summary": 1, "document_comparison": 2}.get(item.profile_id)
            if expected is None:
                return not item.inputs
            if len(item.inputs) != expected or item.tools or self._document_reader is None:
                return False
            snapshot = getattr(self._planner, "snapshot", None)
            profile = snapshot.profiles.get(item.profile_id) if snapshot else None
            if profile is None or profile.allowed_tools != ():
                return False
            try:
                texts = [
                    self._document_reader(identifier, spec.document_hashes[identifier])
                    for identifier in item.inputs
                ]
            except (KeyError, OSError, ValueError):
                return False
            return all(len(text) <= 8192 for text in texts) if expected == 2 else True

        def blocks(identifier: str) -> tuple[tuple[str, str], ...]:
            return admission.blocks(identifier) if admission is not None else ()

        def schedule(items: tuple[IntentTask, ...]) -> _RoundOutcome | None:
            items = tuple(drop_removed(items))
            if not items:
                return None
            if token.is_cancelled():
                for item in items:
                    skip(item, "cancelled")
                return None
            if work_deadline.insufficient():
                for item in items:
                    skip(item, "timeout")
                return None
            remaining_intents = min(
                spec.constraints.max_total_intents - acc.intents_executed - acc.reserved_intents
                - closing_reserve,
                spec.constraints.max_intents_per_round - len(scheduled),
            )
            fit = fit_intents_to_budget(
                items,
                remaining_intents=max(0, remaining_intents),
                remaining_steps=max(
                    0, work_step_limit - acc.steps_used - acc.reserved_steps - closing_reserve,
                ),
                remaining_tool_calls=max(
                    0,
                    spec.constraints.max_total_tool_calls
                    - acc.tool_calls_used
                    - acc.reserved_tool_calls
                    - closing_reserve,
                ),
            )
            for item in fit.dropped:
                skip(item, "budget")
            if admission is not None and fit.dropped:
                admission.note_removed((item.id for item in fit.dropped), "budget")
                # A grant kept for a later wave whose last outstanding owners the fit dropped
                # is withdrawn now (a28a603 re-review BLOCK 4): no owner can use it any more.
                try:
                    admission.fence_grants_of(
                        self._grant_fence, (item.id for item in fit.dropped),
                    )
                except LineageContractError as exc:
                    lineage_abort(exc)
                    return None
            checked = refuse_unchanged_retries(fit.kept)
            if checked is None:
                return None
            fit = replace(
                fit, kept=checked,
                clamped=tuple(c for c in fit.clamped if c.intent_id in {i.id for i in checked}),
            )
            if admission is not None:
                admitted = lineage_gate(fit.kept)
                if admitted is None:
                    return None
                fit = replace(fit, kept=admitted)
                if fit.kept:
                    try:
                        admission.mark_dispatched(
                            (item.id for item in fit.kept), admission.gate_epoch,
                        )
                    except (LineageContractError, IntentContextConflict) as exc:
                        lineage_abort(exc)
                        return None
            if not fit.kept:
                return None
            acc.reserve(
                len(fit.kept),
                sum(i.max_steps for i in fit.kept),
                sum(i.max_tool_calls for i in fit.kept),
            )
            scheduled.update(item.id for item in fit.kept)
            known_secrets = self._model_capture.keys if self._model_capture is not None else ()
            return self._execute_round_intents(
                acc=acc,
                intents=fit.kept,
                run_id=run_id,
                round_index=round_index,
                max_concurrency=spec.constraints.max_concurrency,
                stop_on_worker_failure=spec.constraints.stop_on_worker_failure,
                token=token,
                emit=emit,
                state_lock=state_lock,
                notify_state=notify_state,
                deadline=work_deadline,
                required_work=spec.required_work,
                **({"core_compat": True} if spec.core_compat else {}),
                prerequisite_outputs={
                    item.id: merge_prerequisites(
                        _prerequisite_outputs_for(item, acc, known_secrets=known_secrets),
                        blocks(item.id),
                    )
                    for item in fit.kept
                    if item.depends_on or item.discovery_ids or blocks(item.id)
                },
                pause_gate=pause_gate,
                pause_adjusted_remaining=pause_adjusted_remaining,
                worker_checkpoint=worker_checkpoint,
            )

        independent = []
        held = []
        for item in decision.intents:
            if item.id in blocked:
                continue
            if (
                item.profile_id in {"document_summary", "document_comparison"}
                and not item.depends_on
            ):
                if inputs_ready(item):
                    independent.append(item)
                else:
                    skip(item, "input_unavailable")
            else:
                held.append(item)

        def skip_unapproved(service_error: str = "") -> None:
            # skip() leaves completed, scheduled and already skipped work intact.
            for item in decision.intents:
                if item.id in directly_denied or not item.depends_on:
                    skip(item, "permission_denied", service_error)
                else:
                    skip(item, "input_unavailable", dependency_skip_detail(
                        unmet(dep) for dep in item.depends_on
                    ))

        code = diagnostic.get("reason_code", "gate_error")
        request_index = diagnostic.get("request_index")
        if permission_window is not None:
            permission_window.record(
                {
                    "status": "original_denial",
                    "run_id": run_id,
                    "round": round_index,
                    "denial_seq": denial_seq,
                    "request_index": request_index,
                    "reason_code": code,
                    "original_batch": list(decision.permission_requests),
                    "original_hash": _permission_digest(decision.permission_requests),
                    "permission_intents": {str(index): list(ids) for index, ids in mapping.items()},
                }
            )
        if code in _REVIEW_ERRORS:
            skip_unapproved(code)
            return RunLifecycleStatus.FAILED, EngineStopReason.PERMISSION_DENIED, code
        eligible = (
            permission_window is not None
            and spec.constraints.max_permission_revisions == 1
            and not token.is_cancelled()
            and not work_deadline.insufficient()
            and valid_mapping
            and type(request_index) is int
            and request_index in mapping
            and code in {"invalid_url", "url_scope_rejected", "gate_denied", "request_revision"}
            and self._permission_recovery_gate is not None
            and callable(getattr(self._planner, "revise_permission", None))
            and all(identifier not in acc.worker_artifacts for identifier in mapping[request_index])
            and permission_window.open()
        )
        revision_done = Event()
        revision_result: dict[str, Any] = {}
        # Linked: independent workers below may park while the review window is open, and the
        # paused time they credit to the work deadline must extend this window by the same
        # amount (a pause must not let an approved re-request run out its review window).
        review_deadline = work_deadline.child(
            min(spec.constraints.planner_round_timeout_s or 300.0, 300.0),
            label="permission_review",
            linked=True,
        )

        if eligible:
            original = decision.permission_requests[request_index]
            source = {
                "run_id": run_id,
                "round": round_index,
                "denial_seq": denial_seq,
                "request_index": request_index,
                "intent_ids": list(mapping[request_index]),
                "original_hash": _permission_digest(original),
            }

            def revise() -> None:
                try:
                    with deadline_scope(review_deadline):
                        candidate = self._planner.revise_permission(
                            dict(original),
                            request_index=request_index,
                            reason_code=code,
                            purpose=" ".join(by_id[i].profile_id for i in mapping[request_index]),
                            # Older custom planners take no usage callback.
                            **(
                                {
                                    "record_usage": partial(
                                        acc.token_usage.add, "planner", round_index=acc.round_index
                                    )
                                }
                                if _accepts_keyword(
                                    self._planner.revise_permission, "record_usage"
                                )
                                else {}
                            ),
                        )
                    if (
                        not permission_window.is_open()
                        or token.is_cancelled()
                        or review_deadline.insufficient()
                    ):
                        permission_window.record({**source, "status": "discarded"})
                        return
                    if not _valid_revision(original, candidate):
                        permission_window.record({**source, "status": "invalid_revision"})
                        revision_result["code"] = "invalid_revision"
                        return
                    batch = list(decision.permission_requests)
                    batch[request_index] = candidate
                    candidate_hash = _permission_digest(candidate)
                    comparison = _revision_comparison(original, candidate)
                    permission_window.record(
                        {
                            **source,
                            "status": "submitted",
                            "original": original,
                            "candidate": candidate,
                            "candidate_hash": candidate_hash,
                            "comparison": comparison,
                        }
                    )
                    pending_grant: Callable[[], None] | None = None

                    def stage_grant(grant: Callable[[], None]) -> bool:
                        nonlocal pending_grant
                        if pending_grant is not None:
                            return False
                        if (
                            not permission_window.is_open()
                            or token.is_cancelled()
                            or review_deadline.insufficient()
                        ):
                            return False
                        pending_grant = grant
                        return True

                    try:
                        approved = self._permission_recovery_gate(
                            tuple(batch),
                            stage_grant,
                            {
                                "request_index": request_index,
                                "original_hash": source["original_hash"],
                                "candidate_hash": candidate_hash,
                                "comparison": comparison,
                                "original": {
                                    "tool": original["tool"],
                                    "method": original["method"],
                                    "url": original["url"],
                                    "max_calls": original["max_calls"],
                                },
                                "candidate": {
                                    "tool": candidate["tool"],
                                    "method": candidate["method"],
                                    "url": candidate["url"],
                                    "max_calls": candidate["max_calls"],
                                },
                            },
                        )
                        if isinstance(approved, _ReviewedPermission):
                            approved = stage_grant(approved.grant)
                        revision_code = "approved" if approved and pending_grant else "gate_denied"
                    except PermissionRequestDenied as exc:
                        revision_code = _denial_code(exc.code)
                    except Exception:
                        revision_code = "gate_error"
                    if (
                        not permission_window.is_open()
                        or token.is_cancelled()
                        or review_deadline.insufficient()
                    ):
                        revision_code = "discarded"
                    permission_window.record(
                        {
                            **source,
                            "status": revision_code,
                            "candidate_hash": candidate_hash,
                            "comparison": comparison,
                        }
                    )
                    if revision_code == "approved" and (
                        not permission_window.is_open()
                        or token.is_cancelled()
                        or review_deadline.insufficient()
                    ):
                        permission_window.record({**source, "status": "discarded"})
                        revision_code = "discarded"
                    revision_result.update(
                        batch=tuple(batch),
                        code=revision_code,
                        grant=pending_grant if revision_code == "approved" else None,
                        candidate_hash=candidate_hash,
                        original_hash=source["original_hash"],
                    )
                except Exception:
                    with suppress(Exception):
                        permission_window.record({**source, "status": "revision_failed"})
                finally:
                    revision_done.set()

            # Until the main thread commits a reviewed grant, any early exit discards it.
            diagnostic.update(
                phase="revision", reason_code="discarded", revision_status="discarded",
            )
            Thread(target=revise, daemon=True, name="permission-revision").start()

        independent_outcome = schedule(tuple(independent))
        if lineage_error:
            if permission_window is not None:
                permission_window.close()
            return RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR, lineage_error[0]
        if independent_outcome and independent_outcome.worker_failed:
            if permission_window is not None:
                permission_window.close()
            skip_unapproved()
            return (
                RunLifecycleStatus.FAILED,
                EngineStopReason.WORKER_FAILED,
                independent_outcome.failure_detail,
            )
        revision_code = "revision_failed"
        if eligible:
            while not revision_done.wait(_POLL_S):
                if token.is_cancelled() or review_deadline.insufficient():
                    permission_window.close()
                    break
            review_finished = revision_done.is_set()
            if review_finished:
                grant = revision_result.get("grant")
                if grant is not None:
                    if permission_window.commit(token, review_deadline, grant):
                        revision_code = "approved"
                        if admission is not None:
                            admission.note_granted(
                                revision_result["batch"], admission.current_requests,
                            )
                    else:
                        revision_code = "discarded"
                        with suppress(Exception):
                            permission_window.record({**source, "status": "discarded"})
                else:
                    revision_code = revision_result.get("code", "revision_failed")
            if revision_code != "approved" and revision_code not in _REVIEW_ERRORS:
                if token.is_cancelled():
                    revision_code = "cancelled"
                elif review_deadline.insufficient():
                    revision_code = "deadline_exceeded"
            revision_status = (
                "approved" if revision_code == "approved"
                else "discarded" if revision_code in {"discarded", "cancelled", "deadline_exceeded"}
                else "denied" if revision_code in {"reviewer_declined", "gate_denied"}
                else "failed"
            )
            diagnostic.update(
                phase="revision", reason_code=revision_code, revision_status=revision_status,
            )
            if review_finished:
                emit(
                    EngineEventType.PERMISSION_DECISION,
                    round_index=round_index,
                    original_denial_seq=denial_seq,
                    original_hash=revision_result.get("original_hash", ""),
                    candidate_hash=revision_result.get("candidate_hash", ""),
                    approved=revision_code == "approved",
                    approval_mode=self._permission_approval_mode,
                    revision_status=revision_status,
                    **(
                        {"reason_code": revision_code}
                        if revision_code in {member.value for member in PermissionDenialCode}
                        else {}
                    ),
                )
            permission_window.close()

        if token.is_cancelled():
            for item in decision.intents:
                if item.id not in scheduled:
                    skip(item, "cancelled")
            return RunLifecycleStatus.CANCELLED, EngineStopReason.CANCELLED, token.reason
        if revision_code in _REVIEW_ERRORS:
            skip_unapproved(revision_code)
            return (
                RunLifecycleStatus.FAILED,
                EngineStopReason.PERMISSION_DENIED,
                revision_code,
            )

        approved = revision_code == "approved"
        # Commit-time step: an epoch change during the review is applied to every outstanding
        # intent, and to the grant, before any wave is scheduled.
        if approved and admission is not None and lineage_gate(()) is None:
            return RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR, lineage_error[0]
        if approved:
            pending = [item for item in decision.intents if item.id in blocked or item in held]
            while pending:
                pending = drop_removed(pending)
                ready = [item for item in pending if not any(unmet(dep) for dep in item.depends_on)]
                if not ready:
                    break
                for item in ready:
                    pending.remove(item)
                executable = []
                for item in ready:
                    if any(by_id.get(dep) is None or by_id[dep].inputs for dep in item.depends_on):
                        # Pinned document output is deliberately absent from the public
                        # artifact. A completion marker is not a usable prerequisite.
                        skip(item, "input_unavailable")
                    elif inputs_ready(item):
                        executable.append(item)
                    else:
                        skip(item, "input_unavailable")
                outcome = schedule(tuple(executable))
                if lineage_error:
                    return (
                        RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR, lineage_error[0],
                    )
                if token.is_cancelled():
                    return RunLifecycleStatus.CANCELLED, EngineStopReason.CANCELLED, token.reason
                if outcome and outcome.worker_failed:
                    for item in pending:
                        skip(
                            item, "input_unavailable",
                            dependency_skip_detail(unmet(dep) for dep in item.depends_on),
                        )
                    return (
                        RunLifecycleStatus.FAILED,
                        EngineStopReason.WORKER_FAILED,
                        outcome.failure_detail,
                    )
            for item in pending:
                skip(
                    item, "input_unavailable",
                    dependency_skip_detail(unmet(dep) for dep in item.depends_on),
                )
        else:
            skip_unapproved()

        if work_deadline.insufficient() or (independent_outcome and independent_outcome.timed_out):
            return (
                RunLifecycleStatus.COMPLETED,
                EngineStopReason.DEADLINE_EXCEEDED,
                "time budget exhausted",
            )
        if approved and all(completed(item.id) for item in decision.intents):
            return RunLifecycleStatus.COMPLETED, EngineStopReason.PERMISSION_RECOVERY_COMPLETED, ""
        if approved and any(
            w.round_index == round_index and w.reason == "budget" for w in acc.incomplete_work
        ):
            return (
                RunLifecycleStatus.COMPLETED,
                EngineStopReason.MAX_TOTAL_STEPS,
                "work budget exhausted",
            )
        if approved:
            return (
                RunLifecycleStatus.COMPLETED,
                EngineStopReason.MAX_ROUNDS,
                "original work unfinished",
            )
        return (
            RunLifecycleStatus.COMPLETED,
            EngineStopReason.PERMISSION_DENIED,
            "permission request denied",
        )

    def _finalize_synthesis(
        self,
        *,
        acc: _RunAccumulator,
        objective_spec: ObjectiveSpec,
        run_id: str,
        emit: Callable[..., EngineEvent],
        sink: EventSink,
        stop_reason: EngineStopReason,
        deadline: Deadline | None = None,
        token: CancellationToken | None = None,
        lineage: Callable[[], dict[str, Any] | str] | None = None,
    ) -> None:
        """Assess existing results with one metered, tool-free call.

        The planner may repeat a synthesis that was cut off at the output limit once, while a
        step remains; it reports that extra call through the sink and it is metered too."""
        finalize_synthesis(
            planner=self._planner,
            monotonic=self._monotonic,
            call_bounded=self._call_bounded,
            acc=acc,
            objective_spec=objective_spec,
            run_id=run_id,
            emit=emit,
            sink=sink,
            stop_reason=stop_reason,
            deadline=deadline,
            token=token,
            lineage=lineage,
        )

    def _execute_ordered_round_intents(
        self,
        *,
        spec: ObjectiveSpec,
        acc: _RunAccumulator,
        intents: tuple[IntentTask, ...],
        run_id: str,
        round_index: int,
        max_concurrency: int,
        stop_on_worker_failure: bool,
        token: CancellationToken,
        emit: Callable[..., EngineEvent],
        state_lock: Lock,
        notify_state: Callable[[], None],
        deadline: Deadline,
        lineage_blocks: Callable[[str], tuple[tuple[str, str], ...]] | None = None,
        pause_gate: PauseControl | None = None,
        pause_adjusted_remaining: Callable[[Deadline], float | None] | None = None,
        worker_checkpoint: Callable[[IntentTask], WorkerPauseCheckpoint | None] | None = None,
    ) -> _RoundOutcome:
        """Respect same-round prerequisites while reusing the ordinary worker executor."""
        pending = list(intents)
        by_id = {item.id: item for item in intents}
        progressed = failed = timed_out = False
        failure_detail = ""

        def blocks(identifier: str) -> tuple[tuple[str, str], ...]:
            return lineage_blocks(identifier) if lineage_blocks is not None else ()

        def skip(item: IntentTask, reason: str, detail: str = "") -> None:
            acc.release_reservation(1, item.max_steps, item.max_tool_calls)
            acc.note_skipped(item.id, round_index, reason)
            acc.add_incomplete(item.id, round_index, reason, *((detail,) if detail else ()))
            emit(
                EngineEventType.INTENT_SKIPPED,
                round_index=round_index,
                intent_id=item.id,
                reason=reason,
            )

        def not_ready(item: IntentTask) -> str:
            return dependency_skip_detail(
                dependency_unmet_reason(acc.worker_artifacts.get(dep)) for dep in item.depends_on
            )

        while pending:
            if token.is_cancelled():
                for item in pending:
                    skip(item, "cancelled")
                break
            if failed and stop_on_worker_failure:
                # Fail-fast: a dependent whose producer is not ready is input_unavailable with
                # the same "dependency not ready: <code>" detail as the ordinary gate (BUG-15);
                # an intent with nothing unmet is skipped as before.
                for item in pending:
                    detail = not_ready(item)
                    if detail:
                        skip(item, "input_unavailable", detail)
                    else:
                        skip(item, "skipped")
                break
            present = {item.id for item in pending}
            ready = [item for item in pending if not any(dep in present for dep in item.depends_on)]
            if not ready:
                for item in pending:
                    skip(item, "input_unavailable", not_ready(item))
                break
            for item in ready:
                pending.remove(item)
            runnable: list[IntentTask] = []
            prerequisite_outputs: dict[str, tuple[tuple[str, str], ...]] = {}
            known_secrets = self._model_capture.keys if self._model_capture is not None else ()
            for item in ready:
                if any(by_id.get(dep) is None or by_id[dep].inputs for dep in item.depends_on):
                    skip(item, "input_unavailable")
                    continue
                # A producer that completed after recovering from a tool error satisfies
                # depends_on; a failed, aborted, timed-out or output-less one does not (BUG-15).
                detail = not_ready(item)
                if detail:
                    skip(item, "input_unavailable", detail)
                    continue
                if item.inputs:
                    expected = {"document_summary": 1, "document_comparison": 2}.get(
                        item.profile_id
                    )
                    snapshot = getattr(self._planner, "snapshot", None)
                    profile = snapshot.profiles.get(item.profile_id) if snapshot else None
                    if (
                        expected is None
                        or len(item.inputs) != expected
                        or item.tools
                        or profile is None
                        or profile.allowed_tools != ()
                        or self._document_reader is None
                    ):
                        skip(item, "input_unavailable")
                        continue
                    try:
                        texts = [
                            self._document_reader(identifier, spec.document_hashes[identifier])
                            for identifier in item.inputs
                        ]
                        if expected == 2 and any(len(text) > 8192 for text in texts):
                            raise ValueError("input_unavailable")
                    except (KeyError, OSError, ValueError):
                        skip(item, "input_unavailable")
                        continue
                if item.depends_on or item.discovery_ids or blocks(item.id):
                    prerequisite_outputs[item.id] = merge_prerequisites(
                        _prerequisite_outputs_for(item, acc, known_secrets=known_secrets),
                        blocks(item.id),
                    )
                runnable.append(item)
            if not runnable:
                continue
            phase = self._execute_round_intents(
                acc=acc,
                intents=tuple(runnable),
                run_id=run_id,
                round_index=round_index,
                max_concurrency=max_concurrency,
                stop_on_worker_failure=stop_on_worker_failure,
                token=token,
                emit=emit,
                state_lock=state_lock,
                notify_state=notify_state,
                deadline=deadline,
                prerequisite_outputs=prerequisite_outputs,
                required_work=spec.required_work,
                **({"core_compat": True} if spec.core_compat else {}),
                **(
                    {
                        "pause_gate": pause_gate,
                        "pause_adjusted_remaining": pause_adjusted_remaining,
                        "worker_checkpoint": worker_checkpoint,
                    }
                    if pause_gate is not None or worker_checkpoint is not None else {}
                ),
            )
            progressed |= phase.progressed
            timed_out |= phase.timed_out
            if phase.worker_failed:
                failed = True
                failure_detail = phase.failure_detail
        return _RoundOutcome(
            progressed=progressed,
            worker_failed=failed,
            failure_detail=failure_detail,
            timed_out=timed_out,
        )

    def _execute_round_intents(
        self,
        *,
        acc: _RunAccumulator,
        intents: tuple[IntentTask, ...],
        run_id: str,
        round_index: int,
        max_concurrency: int,
        stop_on_worker_failure: bool,
        token: CancellationToken,
        emit: Callable[..., EngineEvent],
        state_lock: Lock,
        notify_state: Callable[[], None],
        deadline: Deadline | None = None,
        prerequisite_outputs: Mapping[str, tuple[tuple[str, str], ...]] | None = None,
        required_work: Mapping[str, tuple[str, ...]] | None = None,
        pause_gate: PauseControl | None = None,
        pause_adjusted_remaining: Callable[[Deadline], float | None] | None = None,
        worker_checkpoint: Callable[[IntentTask], WorkerPauseCheckpoint | None] | None = None,
        core_compat: bool = False,
    ) -> _RoundOutcome:
        work_deadline = deadline if deadline is not None else Deadline(None, clock=self._monotonic)
        recorder = _DISPATCH_RECORDER.get()
        if recorder is not None:
            # ENH-06 call site 3. A refused record (superseded store, or a close recorded
            # nowhere) has cancelled the run: every worker below then skips as cancelled.
            recorder(round_index, intents)
        for item in intents:
            emit(
                EngineEventType.INTENT_SCHEDULED,
                round_index=round_index,
                intent_id=item.id,
                intent=item.intent,
                target=item.target,
                profile_id=item.profile_id,
                # Harness-stamped narrowing only (BOLA stages, XSS chains); otherwise empty,
                # and the worker receives its profile's tools.
                tools=item.tools,
                **(
                    {"prior_intent_refs": list(item.prior_intent_refs)}
                    if item.prior_intent_refs else {}
                ),
                **({"retry_of": item.retry_of} if item.retry_of is not None else {}),
            )

        abort_remaining = Event()
        results: dict[str, WorkerExecutionArtifact | None] = {}
        worker_errors: dict[str, str] = {}
        timed_out_ids: set[str] = set()
        # `closed` is set (under round_lock) once the engine stops waiting for this round. A
        # worker that finishes afterwards must not touch results/active ids/state.
        round_lock = Lock()
        closed = Event()

        def discard_late(item: IntentTask, what: str) -> None:
            acc.late_results_discarded += 1
            emit(
                EngineEventType.LATE_RESULT_DISCARDED,
                round_index=round_index,
                intent_id=item.id,
                what=what,
            )

        def run_one(item: IntentTask) -> None:
            if (
                (self._model_capture is not None and self._model_capture.failed)
                or token.is_cancelled()
                or (stop_on_worker_failure and abort_remaining.is_set())
            ):
                with round_lock:
                    if not closed.is_set():
                        results[item.id] = None
                return
            if work_deadline.insufficient():
                with round_lock:
                    if not closed.is_set():
                        results[item.id] = None
                        timed_out_ids.add(item.id)
                return

            acc.note_dispatched(item.id, item, round_index)
            with state_lock:
                acc.active_intent_ids.add(item.id)
            notify_state()
            emit(
                EngineEventType.INTENT_STARTED,
                round_index=round_index,
                intent_id=item.id,
                intent=item.intent,
                target=item.target,
            )

            def on_worker_event(payload: dict[str, Any]) -> None:
                if closed.is_set():
                    acc.late_events_dropped += 1
                    return
                if (
                    self._assurance_policy is not None
                    and payload.get("event") == EventType.FINDING.value
                ):
                    # A worker's finding event states the loop's candidate verdict. In a
                    # tier-aware run the public stream carries a finding only as finalized:
                    # the engine emits it after record_findings_and_snapshots below.
                    return
                emit(
                    EngineEventType.WORKER_EVENT,
                    round_index=round_index,
                    intent_id=item.id,
                    worker_run_id=str(payload.get("run_id", "")),
                    worker_event=payload,
                )

            # Engine-owned membership and untrusted upstream outputs: omit empty keywords
            # so older worker test doubles stay compatible.
            required_for = tuple(
                work for work, ids in (required_work or {}).items() if item.id in ids
            )
            prereqs = (
                prerequisite_outputs.get(item.id, ())
                if prerequisite_outputs
                else ()
            )
            extra: dict[str, Any] = {}
            if required_for:
                extra["required_work_ids"] = required_for
            if prereqs:
                extra["prerequisite_outputs"] = prereqs
            try:
                with (
                    deadline_scope(work_deadline),
                    # Counted as running until it parks or returns: the run reads `paused` and
                    # the pause clock runs only once no active worker is mid model/tool call.
                    pause_gate.active_worker() if pause_gate is not None else nullcontext(),
                    # The worker's step loop parks here between steps while the run is paused.
                    worker_pause_scope(
                        worker_checkpoint(item) if worker_checkpoint is not None else None
                    ) as checkpoint,
                ):
                    if item.discovery_ids:
                        # H5 at delivery: a pending pause is waited out first (a paused run
                        # binds no text), then the items are built from this refresh and
                        # placed after the upstream prose, before the lineage blocks.
                        if checkpoint is not None:
                            checkpoint(0)
                        routed = _routed_discovery_items(
                            item, acc,
                            known_secrets=(
                                tuple(self._model_capture.keys)
                                if self._model_capture is not None else ()
                            ),
                        )
                        if routed:
                            deps = len(item.depends_on)
                            extra["prerequisite_outputs"] = (
                                *prereqs[:deps], *routed, *prereqs[deps:],
                            )
                    artifact = self._worker.execute_intent(
                        item,
                        run_id=run_id,
                        round_index=round_index,
                        event_callback=on_worker_event,
                        cancel_check=token.is_cancelled,
                        **extra,
                    )
                # Counted on return, in this worker's thread and before the late-result check:
                # a result the round no longer waits for still spent its tokens.
                result = artifact.result
                counts = getattr(result, "engine_token_counts", None)
                # Custom workers can return just their final usage mapping.
                if counts is None:
                    counts = getattr(result, "usage", None)
                acc.token_usage.add("workers", counts, round_index=round_index)
                with round_lock:
                    late = closed.is_set()
                    if not late:
                        results[item.id] = artifact
                if late:
                    discard_late(item, "result")
                elif stop_on_worker_failure and artifact.result.stop_reason not in (
                    StopReason.COMPLETED,
                    StopReason.TIMEOUT,
                ):
                    abort_remaining.set()
            except Exception as exc:
                with round_lock:
                    late = closed.is_set()
                    if not late:
                        results[item.id] = None
                        worker_errors[item.id] = (
                            "input_unavailable"
                            if isinstance(exc, ValueError) and str(exc) == "input_unavailable"
                            else f"{type(exc).__name__}: {exc}"
                        )
                if late:
                    discard_late(item, "error")
                elif stop_on_worker_failure:
                    abort_remaining.set()
            finally:
                if not closed.is_set():
                    with state_lock:
                        acc.active_intent_ids.discard(item.id)
                    notify_state()

        pool_size = max(1, min(max_concurrency, len(intents)))
        pool = ThreadPoolExecutor(max_workers=pool_size, thread_name_prefix="engine-worker")
        futures = [pool.submit(run_one, item) for item in intents]
        pending = set(futures)
        abandoned = False
        try:
            cancelled_at: float | None = None
            while pending:
                _done, pending = wait(pending, timeout=_POLL_S)
                if not pending:
                    break
                # Parked workers stopped the clock: their time is credited to the deadline when
                # they wake, so a pausable run reads the deadline together with the paused time
                # not yet credited (one consistent read; see pause_adjusted_remaining).
                remaining = (
                    pause_adjusted_remaining(work_deadline)
                    if pause_adjusted_remaining is not None
                    else work_deadline.remaining()
                )
                if remaining is not None and remaining <= -ABANDON_GRACE_SECONDS:
                    abandoned = True
                    break
                if token.is_cancelled():
                    if cancelled_at is None:
                        cancelled_at = time.monotonic()
                    elif time.monotonic() - cancelled_at >= ABANDON_GRACE_SECONDS:
                        abandoned = True
                        break
        finally:
            with round_lock:
                if abandoned:
                    closed.set()
                results = dict(results)
                for item in intents:
                    if abandoned and item.id not in results:
                        results[item.id] = None
                        timed_out_ids.add(item.id)
                        acc.abandoned_intents += 1
            if abandoned:
                with state_lock:
                    for item in intents:
                        acc.active_intent_ids.discard(item.id)
            # Never block on abandoned threads; queued-but-unstarted work is dropped.
            pool.shutdown(wait=not abandoned, cancel_futures=True)

        round_progressed = False
        worker_failed = False
        failure_detail = ""
        timed_out = bool(timed_out_ids)

        for item in intents:
            acc.release_reservation(1, item.max_steps, item.max_tool_calls)
            artifact = results.get(item.id)
            if artifact is None:
                if token.is_cancelled():
                    code, reason = "cancelled", "cancelled"
                elif item.id in worker_errors:
                    reason = worker_errors[item.id]
                    code = "input_unavailable" if reason == "input_unavailable" else "worker_error"
                elif item.id in timed_out_ids:
                    code, reason = "timeout", "time budget exhausted"
                else:
                    code, reason = "skipped", "skipped after worker failure"
                acc.note_skipped(item.id, round_index, code)
                acc.add_incomplete(item.id, round_index, code, reason)
                emit(
                    EngineEventType.INTENT_SKIPPED,
                    round_index=round_index,
                    intent_id=item.id,
                    reason=reason,
                )
                if item.id in worker_errors and stop_on_worker_failure and not worker_failed:
                    worker_failed = True
                    failure_detail = worker_errors[item.id]
                continue

            summary = _ensure_summary(item, artifact, round_index)
            if (
                self._assurance_policy is not None
                and summary.findings != artifact.result.findings
            ):
                # A summary cannot introduce findings its worker result does not hold.
                summary = replace(summary, findings=artifact.result.findings)
            if summary.proposals or core_compat:
                # Iter51: worker proposals are kept only in a core_compat run, screened, and
                # only from an eligible (sharing, no private input) intent; never otherwise.
                kept = screen_proposals(summary.proposals) if core_compat else ()
                summary = replace(
                    summary, proposals=kept if proposal_eligible(item) else (),
                )
            made_progress = acc.record_summary(item, summary, artifact.masked_transactions)
            if summary.progressed is not made_progress:
                summary = replace(summary, progressed=made_progress)
                acc.summaries[-1] = summary
            artifact = replace(artifact, summary=summary)
            acc.worker_artifacts[item.id] = artifact
            acc.note_executed(item.id, len(acc.summaries) - 1, round_index)
            if made_progress:
                round_progressed = True
            if summary.stop_reason is StopReason.TIMEOUT:
                timed_out = True

            emit(
                EngineEventType.INTENT_COMPLETED,
                round_index=round_index,
                intent_id=item.id,
                worker_run_id=artifact.worker_run_id,
                stop_reason=summary.stop_reason,
                steps=summary.steps,
                tool_calls=summary.tool_calls,
                findings=len(summary.findings),
                tool_errors=summary.tool_error_count,
                progressed=made_progress,
                error=summary.error,
            )

            created_vulns = acc.record_findings_and_snapshots(
                item, artifact, revalidator=self._revalidator
            )
            if self._assurance_policy is not None:
                # The held finding events, now with the finalized verdict of each occurrence
                # (the same finding the vulnerability record and every report carry).
                for vuln in created_vulns:
                    emit(
                        EngineEventType.WORKER_EVENT,
                        round_index=round_index,
                        intent_id=item.id,
                        worker_run_id=artifact.worker_run_id,
                        worker_event={
                            "run_id": artifact.worker_run_id,
                            "event": EventType.FINDING.value,
                            "data": redact_event_data(
                                {
                                    "call_id": (
                                        vuln.assessment.producer_call_id
                                        if vuln.assessment is not None else ""
                                    ),
                                    "vulnerability_id": vuln.vulnerability_id,
                                    "finding": to_jsonable(vuln.finding),
                                },
                                max_str_chars=240,
                            ),
                        },
                    )
            for vuln in created_vulns:
                emit(
                    EngineEventType.VULNERABILITY_RECORDED,
                    round_index=round_index,
                    intent_id=item.id,
                    worker_run_id=artifact.worker_run_id,
                    vulnerability_id=vuln.vulnerability_id,
                    check=vuln.finding.check,
                    verdict=vuln.finding.verdict,
                    status=vuln.status,
                    revalidation_status=vuln.revalidation_status,
                    snapshot_ids=vuln.snapshot_ids,
                )

            if (
                stop_on_worker_failure
                and summary.stop_reason not in (StopReason.COMPLETED, StopReason.TIMEOUT)
                and not worker_failed
            ):
                worker_failed = True
                failure_detail = (
                    summary.error or f"worker {item.id} stopped with {summary.stop_reason.value}"
                )

        return _RoundOutcome(
            progressed=round_progressed,
            worker_failed=worker_failed,
            failure_detail=failure_detail,
            timed_out=timed_out,
        )


def _lineage_fence_audit(
    admission: RoundAdmission,
    rejections: tuple[LineageRejection, ...],
    fenced: tuple[tuple[int, GrantWithdrawal], ...],
) -> dict[int, list[list[int]]]:
    """Per rejection position: the `permission_fenced` rows of the fenced requests whose first
    rejected owner, in decision order, is that rejection (else the first one emitted)."""
    audit: dict[int, list[list[int]]] = {}
    if not fenced or not rejections:
        return audit
    lineage = admission.lineage_removed()
    by_id = {
        admission.internal_id(rejection): position for position, rejection in enumerate(rejections)
    }
    for index, withdrawal in fenced:
        owners = admission.owners.get(index, ())
        first = next(
            (identifier for identifier in admission.order
             if identifier in owners and identifier in lineage),
            None,
        )
        position = by_id.get(first, 0) if first is not None else 0
        audit.setdefault(position, []).append([
            admission.fence_positions[index], withdrawal.withdrawn_calls, withdrawal.used_calls,
        ])
    return audit


def _emit_lineage_rejections(
    acc: _RunAccumulator,
    emit: Callable[..., EngineEvent],
    admission: RoundAdmission | None,
    round_index: int,
    rejections: tuple[LineageRejection, ...],
    fenced: tuple[tuple[int, GrantWithdrawal], ...] = (),
    skipped: set[str] | None = None,
) -> None:
    """What a rejection produces at either gate (section 5.5): an INTENT_SKIPPED event with the
    existing reason `input_unavailable`, an IncompleteWork with `prior_intent_ref:<first code>`
    and a journal transition; the placeholder for an ID found excluded at G1 or G2."""
    if admission is None:
        return
    audit = _lineage_fence_audit(admission, rejections, fenced)
    for position, rejection in enumerate(rejections):
        internal = admission.internal_id(rejection)
        if internal in admission.suppressed:
            acc.suppress_id(round_index, internal)
        public = acc.note_skipped(internal, round_index, "input_unavailable")
        if skipped is not None:
            skipped.add(internal)
        acc.add_incomplete(
            public, round_index, "input_unavailable",
            f"prior_intent_ref:{rejection.codes[0][1].value}",
        )
        emit(
            EngineEventType.INTENT_SKIPPED,
            round_index=round_index,
            intent_id=public,
            reason="input_unavailable",
            **({"permission_fenced": audit[position]} if position in audit else {}),
        )


def _abort_lineage_round(
    acc: _RunAccumulator,
    emit: Callable[..., EngineEvent],
    admission: RoundAdmission | None,
    round_index: int,
    fence: GrantFence | None,
    skipped: set[str] | None = None,
) -> None:
    """A LineageFault at G1 or G2: every intent of the decision not yet dispatched (and not yet
    skipped) is skipped with `input_unavailable`, and orphaned grants are fenced."""
    if admission is None:
        return
    pending = set(acc.lineage_pending(round_index))
    for identifier in admission.order:
        if identifier in admission.dispatched or identifier not in pending:
            continue
        if skipped is not None:
            if identifier in skipped:
                continue
            skipped.add(identifier)
        public = acc.note_skipped(identifier, round_index, "input_unavailable")
        acc.add_incomplete(public, round_index, "input_unavailable")
        emit(
            EngineEventType.INTENT_SKIPPED,
            round_index=round_index,
            intent_id=public,
            reason="input_unavailable",
        )
    with suppress(Exception):
        admission.fence_on_fault(fence)


class _RoundOutcome:
    __slots__ = ("progressed", "worker_failed", "failure_detail", "timed_out")

    def __init__(
        self,
        *,
        progressed: bool,
        worker_failed: bool,
        failure_detail: str,
        timed_out: bool = False,
    ) -> None:
        self.progressed = progressed
        self.worker_failed = worker_failed
        self.failure_detail = failure_detail
        self.timed_out = timed_out


def _ensure_summary(
    intent: IntentTask, artifact: WorkerExecutionArtifact, round_index: int
) -> IntentExecutionSummary:
    if artifact.summary is not None:
        return _with_tool_error_count(artifact.summary)
    result = artifact.result
    progressed = bool(result.findings) or bool(result.final_text.strip()) or result.tool_calls > 0
    return IntentExecutionSummary(
        intent_id=intent.id,
        worker_run_id=artifact.worker_run_id,
        round_index=round_index,
        intent=intent.intent,
        target=intent.target,
        stop_reason=result.stop_reason,
        final_text=result.final_text,
        steps=result.steps,
        tool_calls=result.tool_calls,
        findings=result.findings,
        error=result.error,
        progressed=progressed,
    )


def _with_tool_error_count(summary: IntentExecutionSummary) -> IntentExecutionSummary:
    count = sum(1 for act in summary.tool_activities if act.status is ToolStatus.ERROR)
    if count == summary.tool_error_count:
        return summary
    return replace(summary, tool_error_count=count)


def _planner_profile_ids(planner: Any) -> frozenset[str] | None:
    """Profile IDs of the run's capability snapshot; None when the planner exposes none."""
    profiles = getattr(getattr(planner, "snapshot", None), "profiles", None)
    return None if profiles is None else frozenset(profiles)


def _selected_bola_assessment_active(
    spec: ObjectiveSpec, state: ExplorationState, profile_ids: frozenset[str] | None,
) -> bool:
    """Whether compulsory BOLA work (forced replans, the blocked-inventory stop, omission
    records) applies to this undeclared-coverage run.

    Requires a known profile set that can dispatch bola_idor: an unknown set (None, a planner
    without a snapshot) is insufficient evidence. Then a structured request (declaration or
    scan selection) or earlier BOLA work in the run state. The objective text is never read."""
    if not planner_guidance_dispatchable("bola", spec.metadata, profile_ids):
        return False
    selected = spec.metadata.get("scan_profiles")
    return (
        (selected is not None and "bola_idor" in decode_scan_profiles(selected))
        or "bola" in declared_planner_guidance(spec.metadata)
        or bola_assessment_active(state)
    )


def _core_compat_screen(
    holder: CoreCompatState | None, acc: Any, decision: PlannerDecision, round_input: Any,
) -> list[str]:
    """Iter51 core_compat engine screen of `decision`; empty means it may proceed.

    Refusing: a placeholder goal on any intent, any proposal review error on any action, and
    for COMPLETE a proposal left pending or queued. The ledger is replayed from the recorded
    history under the round's lineage disclosure screen (`round_input`, None in legacy mode),
    the same one the planner validated against. When the reviews validate they are applied
    (`ProposalLedger.apply_reviews`) before the decision is recorded, and `holder.proposals`
    becomes that ledger (an adopt binds for good only once its intents are recorded: the next
    replay re-reads it from the recorded decision). Position-only and host-ID-only messages."""
    errors = placeholder_task_errors(decision.intents)
    if decision.action is PlannerAction.CONTINUE:
        errors.extend(duplicate_work_errors(decision.intents))
        errors.extend(repeated_work_errors(decision.intents, acc.decisions, acc.summaries))
    try:
        ledger = proposal_ledger(
            acc.decisions, acc.summaries, allowed=lineage_proposal_filter(round_input),
        )
    except CoreCompatError:
        return [*errors, "the recorded proposal reviews do not replay"]
    review_errors = proposal_review_errors(ledger, decision)
    errors.extend(review_errors)
    if not errors and decision.proposal_reviews:
        ledger.apply_reviews(
            proposal_reviews_of(decision.proposal_reviews),
            action=PlannerAction(decision.action).value,
            issued_intent_ids={core_intent_alias(item.id) for item in decision.intents},
        )
    if holder is not None:
        holder.proposals = ledger
        holder.round_index = decision.round_index
    return errors


def _core_compat_open_proposals(acc: Any) -> bool:
    """Whether the live recorded history (every summary, the sweep workers' included) leaves
    a worker proposal pending or queued. No lineage disclosure screen applies here: the round
    input of the last decision predates the sweep workers' records, and this check surfaces
    nothing, so any eligible proposal counts as open (a history that does not replay too)."""
    try:
        ledger = proposal_ledger(acc.decisions, acc.summaries)
    except CoreCompatError:
        return True
    return bool(ledger.pending() or ledger.queued)


def _requirement_check(
    spec: ObjectiveSpec, acc: Any, decision: PlannerDecision,
) -> tuple[Any, dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]] | None:
    """The tracker restored from the recorded decisions and the report links `decision` is
    checked against, or None when the recorded history does not replay.

    Blocked work is read for the latest worker round, the one before `decision`'s round (the
    planner's `state.round_index`), not the round being decided."""
    tracker = requirement_tracker(spec.requirements)
    try:
        tracker.restore_from_decisions(acc.decisions)
    except RequirementError:
        return None
    completed, blocked = report_links(
        acc.decisions, acc.summaries, acc.incomplete_work, decision.round_index - 1,
    )
    return tracker, completed, blocked


def _known_requirement_links(spec: ObjectiveSpec, decision: PlannerDecision) -> PlannerDecision:
    """`decision` with each intent's `requirement_ids` cut to catalog IDs, each once."""
    known = {f"U{index}" for index in range(1, len(spec.requirements) + 1)}
    intents = tuple(
        replace(item, requirement_ids=tuple(
            dict.fromkeys(rid for rid in item.requirement_ids if rid in known)
        ))
        for item in decision.intents
    )
    return decision if intents == decision.intents else replace(decision, intents=intents)


def _requirement_closure_errors(
    spec: ObjectiveSpec, acc: Any, decision: PlannerDecision,
) -> list[str]:
    """Iter49 engine screen: the errors of `decision.requirement_closures` against the
    recorded state (empty without requirements or without closures)."""
    if not spec.requirements or not decision.requirement_closures:
        return []
    checked = _requirement_check(spec, acc, decision)
    if checked is None:
        return ["the recorded requirement closures do not replay"]
    tracker, completed, blocked = checked
    return tracker.closure_errors(
        decision, completed_intent_ids=completed, blocked_intent_ids=blocked,
    )


def _requirement_gate_errors(spec: ObjectiveSpec, acc: Any, decision: PlannerDecision) -> list[str]:
    """Iter49 engine backstop for run requirements: the closures of a terminal `decision` and,
    for COMPLETE, that no `U<n>` stays open. Independent of the planner that produced it; intent
    links are the planner's contract and are not checked here. Empty without requirements."""
    if not spec.requirements:
        return []
    checked = _requirement_check(spec, acc, decision)
    if checked is None:
        return ["the recorded requirement closures do not replay"]
    tracker, completed, blocked = checked
    return tracker.validate_decision(
        decision, completed_intent_ids=completed, blocked_intent_ids=blocked,
        check_intents=False,
    )


def _coverage_ledger(acc: Any, scope: Any) -> BolaLedger:
    """The BOLA ledger of a declared run, each record checked against its worker's captures."""
    return bola_units(
        acc.build_state(), scope,
        artifacts={
            artifact.worker_run_id: artifact for artifact in acc.worker_artifacts.values()
        },
    )


def _sqli_ledger(acc: Any, scope: Any, spec: Any) -> SqliLedger:
    """The SQLi ledger of a declared run, each record checked against its worker's archive."""
    return sqli_units(
        acc.build_state(), scope, target_origins(spec),
        artifacts={
            artifact.worker_run_id: artifact for artifact in acc.worker_artifacts.values()
        },
    )


def _record_coverage_open(
    acc: Any, ledger: BolaLedger | SqliLedger, round_index: int, blocker: str,
    check: str = BOLA_CHECK,
) -> None:
    """One incomplete-work record per open unit and per gap of a declared run."""
    existing = {(item.intent_id, item.reason) for item in acc.incomplete_work}
    for unit in ledger.open_units():
        key = (f"{check}:{unit.unit_id}", "coverage_unit_open")
        if key not in existing:
            what = (
                f"GET {unit.url}: read route unassessed ({unit.reason}; {blocker})"
                if check == BOLA_CHECK else
                f"GET {unit.url} query parameter {unit.name}: SQLi unassessed "
                f"({unit.reason}; {blocker})"
            )
            acc.add_incomplete(key[0], round_index, key[1], what)
    for gap in ledger.gaps:
        key = (f"{check}:{gap.unit_id}", "coverage_gap")
        if key not in existing:
            acc.add_incomplete(key[0], round_index, key[1], f"{gap.detail} ({blocker})")


def _pending_bola_candidates(acc: Any) -> tuple[str, ...]:
    """Keep script POST leads open until a trustworthy normal source exists."""
    state = acc.build_state()
    attempted = candidate_attempts(state)
    blocked = candidate_route_mismatches(state)
    return tuple(
        candidate.candidate_id
        for candidate in acc.bola_candidates
        if candidate.candidate_id not in attempted
        and blocked.get(candidate.candidate_id, 0) < 2
        and not post_lead_skip_reason(candidate)
        and not post_lead_investigated(candidate, state)
    )


def _record_bola_omissions(
    acc: Any, spec: ObjectiveSpec, round_index: int, blocker: str,
    profile_ids: frozenset[str] | None,
) -> None:
    if not _selected_bola_assessment_active(spec, acc.build_state(), profile_ids):
        return
    existing = {(item.intent_id, item.reason) for item in acc.incomplete_work}
    attempted = candidate_attempts(acc.build_state())
    pending = set(_pending_bola_candidates(acc))
    blocked = candidate_route_mismatches(acc.build_state())
    for candidate in acc.bola_candidates:
        route_mismatch = blocked.get(candidate.candidate_id, 0) >= 2
        script_post = candidate.method == "POST" and candidate.source_kind == "javascript"
        skip_reason = post_lead_skip_reason(candidate)
        investigated = post_lead_investigated(candidate, acc.build_state())
        if (candidate.candidate_id not in pending and not route_mismatch
                and not (script_post and candidate.candidate_id not in attempted
                         and (skip_reason or investigated))):
            continue
        key = (
            candidate.candidate_id,
            "bola_post_lead_review" if script_post and (skip_reason or investigated)
            else "bola_candidate_unassessed",
        )
        if key not in existing:
            reason = (
                "verified requests used a different route twice"
                if route_mismatch else blocker
            )
            if script_post:
                if skip_reason:
                    detail = f"{candidate.url}: REVIEW; skipped ({skip_reason})"
                elif investigated:
                    observed_source = any(
                        post_lead_matches_source(candidate, other)
                        for other in acc.bola_candidates
                    )
                    detail = (
                        f"{candidate.url}: REVIEW; observed normal POST exists, but no "
                        "verified safe case. Ownership, inverse restoration, exact approval, "
                        "or verification result remains unestablished"
                        if observed_source else
                        f"{candidate.url}: REVIEW; investigation produced no trustworthy "
                        "observed normal POST source body; ownership, inverse restoration, "
                        "and exact approval remain unestablished"
                    )
                else:
                    detail = (
                        f"{candidate.url}: REVIEW; JavaScript POST lead not investigated "
                        f"({blocker}); no trustworthy source body or verified case"
                    )
            else:
                detail = (
                    f"{candidate.url}: read route unassessed ({reason}); "
                    "endpoint and authorization unverified"
                )
            acc.add_incomplete(
                candidate.candidate_id, round_index, key[1],
                detail,
            )
    for intent_id, worker_id, transaction_id, url in inventory_gaps(
        acc.build_state(), declared=True
    ):
        key = (f"{worker_id}:{transaction_id}", "bola_inventory_unfinished")
        if key not in existing:
            acc.add_incomplete(
                key[0], round_index, key[1],
                f"{url}: JavaScript capture from {intent_id} not inventoried ({blocker})",
            )
    for summary, partial_count in zip(
        acc.summaries, effective_inventory_partial_counts(acc.build_state()), strict=True
    ):
        if partial_count > 0:
            key = (f"bola-inventory-partial:{summary.worker_run_id}", "bola_inventory_partial")
            if key not in existing:
                acc.add_incomplete(
                    key[0], round_index, key[1],
                    f"{partial_count} API inventory result(s) were partial "
                    f"or exceeded the internal aggregation limit ({blocker})",
                )
        if summary.bola_candidate_omitted_count <= 0:
            continue
        key = (f"bola-candidate-cap:{summary.worker_run_id}", "bola_candidate_limit")
        if key not in existing:
            acc.add_incomplete(
                key[0], round_index, key[1],
                f"{summary.bola_candidate_omitted_count} distinct observed API route leads "
                f"omitted by the 50-candidate limit ({blocker})",
            )


def _coverage_receipts(
    objective_spec: ObjectiveSpec,
    coverage_ledger: BolaLedger | None,
    sqli_ledger: SqliLedger | None,
) -> dict[str, Any] | None:
    return (
        None if coverage_ledger is None and sqli_ledger is None else {
            **(
                {} if coverage_ledger is None else {
                    BOLA_ARTIFACT: (
                        coverage_scope_hash(objective_spec), coverage_ledger.rows()
                    ),
                }
            ),
            **(
                {} if sqli_ledger is None else {
                    SQLI_ARTIFACT: (
                        coverage_scope_hash(objective_spec), sqli_ledger.rows()
                    ),
                }
            ),
        }
    )


def _coverage_settlement(
    objective_spec: ObjectiveSpec,
    run_profile_ids: frozenset[str] | None,
    coverage_ledger: BolaLedger | None,
    sqli_ledger: SqliLedger | None,
    final_state: ExplorationState,
) -> dict[str, Any]:
    return dict(
        # Invariant of a declared run: the ledger receipt is closed exactly when this
        # list holds no `bola:` entry. Both come from the same ledger.
        coverage_unfinished=[*(list(coverage_ledger.open_items())
        if coverage_ledger is not None else [
            w.intent_id
            for w in final_state.incomplete_work
            if _selected_bola_assessment_active(
                objective_spec, final_state, run_profile_ids
            )
            and w.reason in {
                "bola_candidate_unassessed",
                "bola_post_lead_review",
                "bola_inventory_unfinished",
                "bola_inventory_partial",
                "bola_candidate_limit",
                "bola_inventory_secret_blocked",
            }
        ]), *(() if sqli_ledger is None else sqli_ledger.open_items())],
        coverage_counts=(
            None if coverage_ledger is None and sqli_ledger is None else {
                **(
                    {} if coverage_ledger is None
                    else {BOLA_CHECK: coverage_ledger.counts()}
                ),
                **({} if sqli_ledger is None else {SQLI_CHECK: sqli_ledger.counts()}),
            }
        ),
    )


def _candidate_text(value: str, intent_id: str) -> str:
    """Remove a planner-generated id while retaining the candidate's semantics."""
    return " ".join(value.replace(intent_id, "<intent_id>").split())


def _round_candidate_key(intents: tuple[IntentTask, ...]) -> tuple[tuple[Any, ...], ...]:
    """Stable identity for detecting a repeated ineffective action across rounds."""
    return tuple(
        (
            _candidate_text(item.intent, item.id),
            _candidate_text(item.task, item.id),
            _candidate_text(item.instructions, item.id),
            item.target.strip(),
            item.candidate_id,
            item.profile_id,
            tuple(item.tools),
        )
        for item in intents
    )
