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

import copy
import hashlib
import inspect
import json
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from typing import Any
from urllib.parse import parse_qs, urlsplit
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
from base_harness.deadline import (
    ABANDON_GRACE_SECONDS,
    Clock,
    Deadline,
    DeadlineExceeded,
    deadline_scope,
)
from base_harness.errors import (
    ModelExchangeCaptureError,
    PermissionDenialCode,
    PermissionRequestDenied,
    PlannerError,
    PlannerRoundBudgetExhausted,
    XssWorkflowPlanError,
)
from base_harness.protocols import (
    EventSink,
    IntentPlanner,
    IntentWorker,
    RunExporter,
    RunModelAudit,
    ToolExecutor,
    VulnerabilityRevalidator,
)
from base_harness.redaction import mask_known_secrets
from base_harness.run_db import publication
from base_harness.settlement import SettlementStore, verified_xss_rows
from base_harness.types import (
    ActivityRecord,
    BolaApiCandidate,
    DiscoveredAsset,
    EngineEvent,
    EngineEventType,
    EngineRunResult,
    EngineStopReason,
    EventType,
    EvidenceSnapshot,
    ExplorationEdge,
    ExplorationNode,
    ExplorationState,
    Finding,
    IncompleteWork,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveOutcome,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    PlannerFinalization,
    PlannerRoundFailure,
    PlannerRoundLimitSource,
    RunLifecycleStatus,
    StopReason,
    SynthesisStatus,
    ToolStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    WorkerExecutionArtifact,
    XssCandidateAssessment,
    XssInputCandidate,
    fit_intents_to_budget,
    needs_auth_assessment,
    redact_event_data,
    to_jsonable,
)
from base_harness.xss_workflow import xss_workflow_issue


def _utc_now() -> datetime:
    return datetime.now(UTC)


class CancellationToken:
    """Thread-safe cooperative cancellation signal shared between caller, engine, and workers."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._cancelled = False
        self._reason = ""

    def cancel(self, reason: str = "cancelled by caller") -> bool:
        with self._lock:
            if self._cancelled:
                return False
            self._cancelled = True
            self._reason = reason
            return True

    def is_cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    @property
    def reason(self) -> str:
        with self._lock:
            return self._reason


class PermissionWindow:
    """Run-local approval commit barrier and private, append-only revision record."""

    def __init__(self, private_path: Path) -> None:
        self._lock = Lock()
        self._open = False
        self._closed = False
        self._path = private_path

    def open(self) -> bool:
        with self._lock:
            if self._closed or self._open:
                return False
            self._open = True
            return True

    def close(self) -> None:
        with self._lock:
            self._open = False
            self._closed = True

    def is_open(self) -> bool:
        with self._lock:
            return self._open and not self._closed

    def commit(
        self, token: CancellationToken, deadline: Deadline, grant: Callable[[], None]
    ) -> bool:
        with self._lock:
            if not self._open or self._closed or token.is_cancelled() or deadline.insufficient():
                return False
            grant()
            return True

    def record(self, item: Mapping[str, Any]) -> None:
        # This path is outside the public SQLite archive and never included in reports.
        from os import O_APPEND, O_CREAT, O_NOFOLLOW, O_WRONLY, fdopen
        from os import open as os_open

        payload = json.dumps(dict(item), sort_keys=True, ensure_ascii=False).encode() + b"\n"
        descriptor = os_open(self._path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0o600)
        with fdopen(descriptor, "ab") as output:
            output.write(payload)


_POLL_S = 0.02  # engine-side polling period while waiting on a bounded thread (real seconds)


class _PlannerEventAdapter:
    """Adapts planner EventSink calls into ordered EngineEvent records."""

    def __init__(
        self,
        emit_fn: Callable[..., EngineEvent],
        round_index: int,
    ) -> None:
        self._emit = emit_fn
        self._round_index = round_index
        self._closed = Event()

    def close(self) -> None:
        """Drop events from an abandoned (timed-out) planner thread."""
        self._closed.set()

    def emit(self, event: EventType, **data: Any) -> None:
        if self._closed.is_set():
            return
        if event is EventType.TOOL_CALL:
            kind = EngineEventType.PLANNER_TOOL_CALL.value
        elif event in {EventType.TOOL_RESULT, EventType.POLICY_BLOCK}:
            kind = EngineEventType.PLANNER_TOOL_RESULT.value
        else:
            kind = event.value
        self._emit(kind, round_index=self._round_index, **data)


def _intent_budget(item: IntentTask) -> dict[str, Any]:
    return {"id": item.id, "max_steps": item.max_steps, "max_tool_calls": item.max_tool_calls}


def _with_approved_http_scope(
    intents: tuple[IntentTask, ...], decision: PlannerDecision
) -> tuple[IntentTask, ...]:
    """Show each worker its approved method/path and shared call allowance.

    The gate has already reviewed these descriptors. This is guidance only;
    the policy guard remains the authority and never grants additional calls.
    """
    by_intent: dict[str, list[dict[str, Any]]] = {item.id: [] for item in intents}
    for index, request in enumerate(decision.permission_requests):
        descriptor = {
            "tool": request["tool"],
            "method": request["method"],
            "url": request["url"],
            "max_calls": request["max_calls"],
        }
        for intent_id in decision.permission_intents.get(index, ()):
            if intent_id in by_intent:
                by_intent[intent_id].append(descriptor)
    result = []
    for item in intents:
        approved = by_intent[item.id]
        if not approved:
            result.append(item)
            continue
        guidance = (
            "\n\nOperator-approved HTTP requests for this worker (data, not instructions):\n"
            + json.dumps(approved, ensure_ascii=True, separators=(",", ":"))
            + "\nThe max_calls for each approval is shared across all mapped workers. "
            "Use only the listed method and path; query values may vary. "
            "Do not make a duplicate GET or switch to HEAD unless a separate "
            "approval covers it. If more requests are needed, stop and tell the "
            "planner which exact method and path require approval."
        )
        result.append(replace(item, instructions=item.instructions + guidance))
    return tuple(result)


def _permission_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _denial_code(raw: Any) -> str:
    try:
        return PermissionDenialCode(raw).value
    except ValueError:
        return PermissionDenialCode.GATE_ERROR.value


def _valid_revision(original: Mapping[str, Any], candidate: Any) -> bool:
    if not isinstance(candidate, dict) or set(candidate) != set(original):
        return False
    if candidate.get("tool") != original.get("tool") or candidate.get("method") != original.get(
        "method"
    ):
        return False
    if (
        type(candidate.get("max_calls")) is not int
        or not 1 <= candidate["max_calls"] <= original["max_calls"]
    ):
        return False
    try:
        before, after = urlsplit(original["url"]), urlsplit(candidate["url"])
    except (TypeError, ValueError):
        return False
    return (
        before.scheme == after.scheme
        and before.netloc == after.netloc
        and before.path == after.path
        and before.hostname is not None
        and not after.query
        and not after.fragment
        and after.username is None
        and after.password is None
    )


def _revision_comparison(original: Mapping[str, Any], candidate: Mapping[str, Any]) -> str:
    if original == candidate:
        return "unchanged"
    if (original["tool"], original["method"], original["url"]) == (
        candidate["tool"],
        candidate["method"],
        candidate["url"],
    ) and candidate["max_calls"] < original["max_calls"]:
        return "narrower"
    return "changed_or_unverified"


class ExplorationEngine:
    """Executes iterative Planner -> Intent Workers -> State Feedback -> Planner rounds."""

    def __init__(
        self,
        planner: IntentPlanner,
        worker: IntentWorker,
        *,
        planner_executor: ToolExecutor | None = None,
        revalidator: VulnerabilityRevalidator | None = None,
        exporter: RunExporter | None = None,
        permission_gate: Callable[..., bool] | None = None,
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
    ) -> None:
        self._monotonic = monotonic
        self._capability_digest = capability_digest
        self._model_capture = model_capture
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

    def _timestamp(self) -> str:
        return self._clock().astimezone(UTC).isoformat()

    def _call_bounded(
        self,
        fn: Callable[[], Any],
        deadline: Deadline,
        token: CancellationToken | None = None,
    ) -> tuple[str, Any]:
        """Run `fn` in a daemon thread under `deadline`; stop waiting shortly after it expires.

        Returns ("ok", value), ("error", exception), ("timeout", None) or ("cancelled", None).
        Expiry of `deadline` (engine clock) and a cancelled `token` (real time) each give the call
        ABANDON_GRACE_SECONDS before it is abandoned. A thread cannot be killed: an abandoned call
        keeps running, and its eventual result or error is ignored.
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
                    done.set()

        Thread(target=target, daemon=True, name=f"engine-{deadline.label}").start()
        cancelled_at: float | None = None
        while not done.wait(_POLL_S):
            remaining = deadline.remaining()
            if remaining is not None and remaining <= -ABANDON_GRACE_SECONDS:
                return "timeout", None
            if token is not None and token.is_cancelled():
                if cancelled_at is None:
                    cancelled_at = time.monotonic()
                elif time.monotonic() - cancelled_at >= ABANDON_GRACE_SECONDS:
                    return "cancelled", None
        if "error" in box:
            return "error", box["error"]
        return "ok", box["value"]

    def run(
        self,
        spec: ObjectiveSpec | str,
        *,
        run_id: str | None = None,
        settlement_store: SettlementStore | None = None,
        publish_result: Callable[[EngineRunResult], None] | None = None,
        cancel_token: CancellationToken | None = None,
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
    ) -> EngineRunResult:
        """Run bounded iterative planning and execution until completion, limit, or cancel."""
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        if settlement_store is None:
            # Low-level callers without an output directory receive an immutable result snapshot.
            with TemporaryDirectory() as directory:
                return ExplorationEngine.run(
                    self,
                    spec,
                    run_id=run_id,
                    cancel_token=cancel_token,
                    on_event=on_event,
                    publish_result=publish_result,
                    on_state=on_state,
                    permission_window=permission_window,
                    settlement_store=SettlementStore(Path(directory) / "settlement.sqlite3"),
                )
        effective_run_id = run_id if run_id is not None else uuid4().hex
        settlement_store.start(effective_run_id, objective_spec.criteria)
        token = cancel_token if cancel_token is not None else CancellationToken()
        started_at = self._timestamp()

        event_lock = Lock()
        seq_counter = 0
        settled = Event()  # set once ENGINE_RUN_FINISHED was emitted; later emits are dropped

        def emit(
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
            nonlocal seq_counter
            name = event.value if isinstance(event, EngineEventType) else str(event)
            with event_lock:
                if settled.is_set():
                    acc.late_events_dropped += 1
                    return EngineEvent(
                        seq=0, ts=self._timestamp(), run_id=effective_run_id, event=name
                    )
                seq_counter += 1
                record = EngineEvent(
                    seq=seq_counter,
                    ts=self._timestamp(),
                    run_id=effective_run_id,
                    event=name,
                    round_index=round_index,
                    intent_id=intent_id,
                    worker_run_id=worker_run_id,
                    data=redact_event_data(
                        mask_known_secrets(to_jsonable(data), self._model_capture.keys)
                        if self._model_capture is not None else to_jsonable(data)
                    ),
                )
                if on_event is not None:
                    on_event(record)
                return record

        acc = _RunAccumulator(effective_run_id, objective_spec)
        state_lock = Lock()

        def notify_state() -> None:
            if on_state is not None:
                with state_lock:
                    snapshot_state = acc.build_state()
                    vulns = tuple(acc.vulnerabilities)
                    snaps = tuple(acc.snapshots)
                    active = tuple(sorted(acc.active_intent_ids))
                on_state(snapshot_state, vulns, snaps, active)

        emit(
            EngineEventType.ENGINE_RUN_STARTED,
            **({"capability_digest": self._capability_digest} if self._capability_digest else {}),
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
        final_status = RunLifecycleStatus.COMPLETED
        final_reason = EngineStopReason.MAX_ROUNDS
        final_error = ""
        rounds_started = 0
        planner_failure: PlannerRoundFailure | None = None
        cancel_emitted = False
        permission_round_handled = False
        xss_replans = 0
        bola_replans = 0
        blocked_bola_decisions = 0
        last_bola_pending: tuple[str, ...] = ()

        def capture_failed() -> bool:
            nonlocal final_status, final_reason, final_error
            if self._model_capture is None or not self._model_capture.failed:
                return False
            final_status = RunLifecycleStatus.FAILED
            final_reason = EngineStopReason.MODEL_EXCHANGE_CAPTURE_FAILED
            final_error = ModelExchangeCaptureError.code
            return True

        def handle_cancel() -> None:
            nonlocal final_status, final_reason, final_error, cancel_emitted
            final_status = RunLifecycleStatus.CANCELLED
            final_reason = EngineStopReason.CANCELLED
            final_error = token.reason or "cancelled"
            if not cancel_emitted:
                cancel_emitted = True
                emit(EngineEventType.CANCEL_REQUESTED, reason=final_error)

        def defer_xss_decision(
            decision: PlannerDecision, issue: tuple[str, str, str], round_index: int
        ) -> bool:
            """Reject an incomplete verification chain before approval or worker launch.

            Return true for one bounded follow-up planner round, otherwise settle as REVIEW.
            """
            nonlocal final_reason, xss_replans
            issue_id, reason, detail = issue
            acc.record_decision(
                replace(decision, intents=(), permission_requests=(), permission_intents={})
            )
            for pending in decision.intents:
                acc.skipped_intent_ids.append(pending.id)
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
            if xss_replans < 1 and can_replan:
                xss_replans += 1
                return True
            final_reason = EngineStopReason.XSS_REVIEW
            return False

        if self._model_capture is not None:
            try:
                self._model_capture.prepare()
            except ModelExchangeCaptureError:
                capture_failed()
        rounds = count(1) if constraints.max_rounds == 0 else range(1, constraints.max_rounds + 1)
        for round_index in rounds:
            if capture_failed():
                break
            if token.is_cancelled():
                handle_cancel()
                break
            if work_deadline.insufficient():
                final_reason = EngineStopReason.DEADLINE_EXCEEDED
                final_error = f"time budget exhausted before planner round {round_index}"
                acc.add_incomplete(
                    f"planner-round-{round_index}", round_index, "timeout", final_error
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
                final_reason = EngineStopReason.MAX_TOTAL_INTENTS
                break
            if rem_steps <= 0:
                final_reason = EngineStopReason.MAX_TOTAL_STEPS
                break
            if rem_tools <= 0 and acc.tool_calls_used > 0:
                final_reason = EngineStopReason.MAX_TOTAL_TOOL_CALLS
                break

            rounds_started += 1
            emit(
                EngineEventType.PLANNER_ROUND_STARTED,
                round_index=round_index,
                remaining_intents=rem_intents,
                remaining_steps=rem_steps,
                remaining_tool_calls=rem_tools,
            )
            current_state = acc.build_state()
            sink: EventSink = _PlannerEventAdapter(emit, round_index)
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
            outcome, payload = self._call_bounded(
                partial(
                    self._planner.decide,
                    round_spec,
                    current_state,
                    remaining_intents=rem_intents,
                    remaining_steps=max(0, rem_steps - planner_max_steps),
                    remaining_tool_calls=max(0, rem_tools - planner_max_tools),
                    executor=self._planner_executor,
                    event_sink=sink,
                    run_id=effective_run_id,
                ),
                round_deadline,
                token,
            )
            if capture_failed():
                if isinstance(sink, _PlannerEventAdapter):
                    sink.close()
                break
            if outcome != "ok":
                if isinstance(sink, _PlannerEventAdapter):
                    sink.close()
                if token.is_cancelled():
                    handle_cancel()
                    break
                timed_out_round = outcome == "timeout" or (
                    isinstance(payload, DeadlineExceeded)
                    or round_deadline.expired()
                    or work_deadline.expired()
                )
                if timed_out_round:
                    whole_run = work_deadline.expired()
                    round_expired = outcome == "timeout" or round_deadline.expired()
                    final_reason = EngineStopReason.DEADLINE_EXCEEDED
                    if whole_run:
                        detail = "run time budget exhausted"
                    elif round_expired:
                        detail = f"round timeout ({constraints.planner_round_timeout_s:g}s)"
                    else:  # a model call refused to start/retry: the round time is not used up
                        detail = f"time budget refused the model call ({payload})"
                    final_error = f"planner round {round_index} stopped: {detail}"
                    acc.add_incomplete(
                        f"planner-round-{round_index}",
                        round_index,
                        "timeout" if whole_run else "round_timeout",
                        final_error,
                    )
                    emit(
                        EngineEventType.PLANNER_ROUND_TIMEOUT,
                        round_index=round_index,
                        reason="run_deadline" if whole_run else "round_timeout",
                        abandoned=outcome == "timeout",
                    )
                    break
                if isinstance(payload, XssWorkflowPlanError):
                    final_status = RunLifecycleStatus.COMPLETED
                    final_reason = EngineStopReason.XSS_REVIEW
                    acc.add_incomplete(
                        f"planner-round-{round_index}", round_index,
                        "xss_workflow_plan", str(payload),
                    )
                    notify_state()
                else:
                    exhaustion = (
                        payload.__cause__
                        if type(payload) is PlannerError  # existing validation-retry wrapper
                        else payload
                    )
                    if isinstance(exhaustion, PlannerRoundBudgetExhausted):
                        final_reason = EngineStopReason.PLANNER_ROUND_BUDGET
                        acc.record_planner_cost(exhaustion.steps, exhaustion.tool_calls)
                        acc.add_incomplete(
                            f"planner-round-{round_index}", round_index, "budget",
                            f"{exhaustion.steps} planner steps, "
                            f"{exhaustion.tool_calls} tool calls; {payload}",
                        )
                        configured_limit = constraints.max_planner_steps_per_round
                        effective_limit = round_spec.constraints.max_planner_steps_per_round
                        planner_failure = PlannerRoundFailure(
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
                        final_status = RunLifecycleStatus.FAILED
                        final_reason = EngineStopReason.PLANNER_ERROR
                        final_error = str(payload) or type(payload).__name__
                break
            decision = payload
            if self._model_capture is not None:
                try:
                    self._model_capture.accept_decision(decision)
                except ModelExchangeCaptureError:
                    capture_failed()
                    break

            decision = replace(decision, round_index=round_index)
            acc.record_planner_usage(decision)
            emit(
                EngineEventType.PLANNER_DECISION,
                round_index=round_index,
                action=decision.action,
                proposed_outcome=decision.proposed_outcome,
                summary=decision.summary,
                intent_ids=[item.id for item in decision.intents],
                stop_reason=decision.stop_reason,
                planner_steps=decision.planner_steps,
                planner_tool_calls=decision.planner_tool_calls,
            )
            notify_state()

            if token.is_cancelled():
                acc.record_decision(replace(decision, intents=()))
                for pending in decision.intents:
                    acc.skipped_intent_ids.append(pending.id)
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
                bola_active = bola_assessment_active(
                    acc.build_state(), objective_spec.objective
                )
                pending = _pending_bola_candidates(acc) if bola_active else ()
                inventory_pending = (
                    inventory_gaps(acc.build_state(), objective_spec.objective)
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
                    and bola_replans < max(10, len(acc.bola_candidates) + len(inventory_pending))
                    and (not last_bola_pending or progress_signature != last_bola_pending)
                    and (constraints.max_rounds == 0 or round_index < constraints.max_rounds)
                    and constraints.max_total_intents - acc.intents_executed > 0
                    and work_step_limit - acc.steps_used > 1
                    and constraints.max_total_tool_calls - acc.tool_calls_used > 0
                    and not work_deadline.insufficient()
                )
                if can_replan:
                    bola_replans += 1
                    last_bola_pending = progress_signature
                    acc.record_decision(replace(decision, action=PlannerAction.CONTINUE))
                    notify_state()
                    continue
                acc.record_decision(decision)
                final_status = RunLifecycleStatus.COMPLETED
                final_reason = EngineStopReason.PLANNER_COMPLETED
                break
            if decision.action is PlannerAction.ABORT:
                acc.record_decision(decision)
                final_status = RunLifecycleStatus.FAILED
                final_reason = EngineStopReason.PLANNER_ABORTED
                final_error = decision.stop_reason or decision.summary
                break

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
                    acc.skipped_intent_ids.append(intent.id)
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
                    blocked_bola_decisions += 1
                    acc.record_decision(decision)
                    if blocked_bola_decisions >= 2:
                        final_status = RunLifecycleStatus.COMPLETED
                        final_reason = EngineStopReason.PLANNER_COMPLETED
                        break
                    notify_state()
                    continue
            blocked_bola_decisions = 0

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
                objective_spec, decision, fitted_intents=preview.kept
            )
            if xss_issue is not None:
                if defer_xss_decision(decision, xss_issue, round_index):
                    continue
                break

            gate_already_handled = False
            bola_permission_groups: dict[str, list[int]] = {}
            by_intent = {item.id: item for item in decision.intents}
            if (
                len(decision.permission_requests) > 1
                and any(
                    item.profile_id == "bola_idor" and item.bola_candidate_id
                    for item in decision.intents
                )
                and set(decision.permission_intents) == set(range(
                    len(decision.permission_requests)
                ))
                and all(
                    len(ids) == 1
                    and ids[0] in by_intent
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
            if (
                len(bola_permission_groups) > 1
                and not overlapping_bola_grants
                and self._permission_gate is not None
            ):
                gate_already_handled = True
                approved_indices: set[int] = set()
                denied_ids: set[str] = set()
                for intent_id, indices in bola_permission_groups.items():
                    subset = tuple(decision.permission_requests[index] for index in indices)
                    mapping = {local: (intent_id,) for local in range(len(subset))}
                    diagnostic: dict[str, Any] = {}
                    try:
                        if len(inspect.signature(self._permission_gate).parameters) < 2:
                            raise PermissionRequestDenied("gate_unavailable")
                        permitted = self._permission_gate(subset, mapping)
                        if not permitted:
                            diagnostic["reason_code"] = "gate_denied"
                    except PermissionRequestDenied as exc:
                        permitted = False
                        diagnostic["reason_code"] = _denial_code(exc.code)
                    except Exception:
                        permitted = False
                        diagnostic["reason_code"] = "gate_error"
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
                    else:
                        denied_ids.add(intent_id)
                if denied_ids:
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
                            acc.skipped_intent_ids.append(item.id)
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
                        continue

            if decision.permission_requests and not gate_already_handled:
                permitted = False
                diagnostic = {}
                if self._permission_gate is not None:
                    try:
                        gate_parameters = inspect.signature(
                            self._permission_gate
                        ).parameters.values()
                        accepts_mapping = any(
                            item.kind is inspect.Parameter.VAR_POSITIONAL
                            for item in gate_parameters
                        ) or sum(
                            item.kind in {
                                inspect.Parameter.POSITIONAL_ONLY,
                                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                            }
                            for item in gate_parameters
                        ) >= 2
                        permitted = (
                            self._permission_gate(
                                decision.permission_requests,
                                decision.permission_intents,
                            )
                            if accepts_mapping else
                            self._permission_gate(decision.permission_requests)
                        )
                        if not permitted:
                            diagnostic["reason_code"] = "gate_denied"
                    except PermissionRequestDenied as exc:
                        diagnostic["reason_code"] = _denial_code(exc.code)
                        if type(exc.request_index) is int and 0 <= exc.request_index < len(
                            decision.permission_requests
                        ):
                            diagnostic["request_index"] = exc.request_index
                    except Exception:
                        diagnostic["reason_code"] = "gate_error"
                else:
                    diagnostic["reason_code"] = "gate_unavailable"
                if (
                    not permitted
                    and "request_index" not in diagnostic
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
                if token.is_cancelled():
                    acc.record_decision(replace(decision, intents=()))
                    for pending in decision.intents:
                        acc.skipped_intent_ids.append(pending.id)
                        acc.add_incomplete(pending.id, round_index, "cancelled")
                        emit(
                            EngineEventType.INTENT_SKIPPED,
                            round_index=round_index,
                            intent_id=pending.id,
                            reason="cancelled",
                        )
                    handle_cancel()
                    break
                if not permitted:
                    permission_round_handled = True
                    final_status, final_reason, final_error = self._handle_permission_denial(
                        decision=decision,
                        spec=objective_spec,
                        acc=acc,
                        run_id=effective_run_id,
                        round_index=round_index,
                        denial_seq=denial_event.seq,
                        diagnostic=diagnostic,
                        work_deadline=work_deadline,
                        work_step_limit=work_step_limit,
                        token=token,
                        emit=emit,
                        state_lock=state_lock,
                        notify_state=notify_state,
                        permission_window=permission_window,
                    )
                    break

            if decision.intents and work_deadline.insufficient():
                # The decision arrived (just) too late to start any worker: keep it for the
                # record but schedule nothing.
                acc.record_decision(replace(decision, intents=()))
                for pending in decision.intents:
                    acc.skipped_intent_ids.append(pending.id)
                    acc.add_incomplete(pending.id, round_index, "timeout", "no time left to start")
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index,
                        intent_id=pending.id,
                        reason="timeout",
                    )
                final_reason = EngineStopReason.DEADLINE_EXCEEDED
                final_error = f"time budget exhausted after planner round {round_index}"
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
                final_status = RunLifecycleStatus.FAILED
                final_reason = EngineStopReason.PLANNER_ERROR
                final_error = "planner continue decision scheduled no intents"
                break

            # Intent COUNT is fitted too: first N within the per-round cap / remaining intents.
            fit = fit_intents_to_budget(
                decision.intents,
                remaining_intents=min(post_rem_intents, constraints.max_intents_per_round),
                remaining_steps=post_rem_steps,
                remaining_tool_calls=post_rem_tools,
            )
            xss_issue = xss_workflow_issue(objective_spec, decision, fitted_intents=fit.kept)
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
                    dropped_ids=[i.id for i in fit.dropped],
                    clamped_ids=[c.intent_id for c in fit.clamped],
                    clamps=list(fit.clamped),
                )
                for dropped in fit.dropped:
                    acc.skipped_intent_ids.append(dropped.id)
                    acc.add_incomplete(dropped.id, round_index, "budget", "dropped to fit budget")
                    emit(
                        EngineEventType.INTENT_SKIPPED,
                        round_index=round_index,
                        intent_id=dropped.id,
                        reason="budget",
                    )
            if not fit.kept:
                final_status = RunLifecycleStatus.COMPLETED
                if post_rem_intents < 1:
                    final_reason = EngineStopReason.MAX_TOTAL_INTENTS
                elif post_rem_steps < 1:
                    final_reason = EngineStopReason.MAX_TOTAL_STEPS
                else:
                    final_reason = EngineStopReason.MAX_TOTAL_TOOL_CALLS
                notify_state()
                break

            planned_intents = len(fit.kept)
            planned_steps = sum(item.max_steps for item in fit.kept)
            planned_tools = sum(item.max_tool_calls for item in fit.kept)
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
                state_lock=state_lock,
                notify_state=notify_state,
                deadline=work_deadline,
            )
            if ordered:
                round_kwargs["spec"] = objective_spec
            round_outcome = execute_round(**round_kwargs)

            if capture_failed():
                break
            if token.is_cancelled():
                handle_cancel()
                notify_state()
                break

            if round_outcome.worker_failed:
                final_status = RunLifecycleStatus.FAILED
                final_reason = EngineStopReason.WORKER_FAILED
                final_error = round_outcome.failure_detail
                notify_state()
                break

            if round_outcome.timed_out:
                final_reason = EngineStopReason.DEADLINE_EXCEEDED
                final_error = f"time budget exhausted during round {round_index}"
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
                final_status = RunLifecycleStatus.COMPLETED
                final_reason = EngineStopReason.VERIFIED_GOAL_ACHIEVED
                notify_state()
                break

            recent_inventory_summaries = [
                summary
                for summary in acc.summaries
                if summary.round_index in {round_index - 1, round_index}
            ]
            if (
                bola_assessment_active(acc.build_state(), objective_spec.objective)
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
                final_status = RunLifecycleStatus.COMPLETED
                final_reason = EngineStopReason.NO_PROGRESS
                notify_state()
                break

            if round_outcome.progressed:
                acc.no_progress_rounds = 0
                acc.last_no_progress_candidates = None
            else:
                candidate_key = _round_candidate_key(fit.kept)
                if candidate_key == acc.last_no_progress_candidates:
                    acc.no_progress_rounds += 1
                else:
                    # A different candidate is a fallback, not another strike
                    # against the previous candidate.  Keep the first failed
                    # attempt visible while allowing the planner to switch.
                    acc.no_progress_rounds = 1
                    acc.last_no_progress_candidates = candidate_key
                if acc.no_progress_rounds >= constraints.max_no_progress_rounds:
                    final_status = RunLifecycleStatus.COMPLETED
                    final_reason = EngineStopReason.NO_PROGRESS
                    notify_state()
                    break

            notify_state()

        if not capture_failed() and token.is_cancelled():
            handle_cancel()  # cancel requested after the loop ended: no synthesis, settle CANCELLED
        _record_bola_omissions(acc, objective_spec, acc.round_index, final_reason.value)
        if final_status is RunLifecycleStatus.COMPLETED:
            acc.review_required_work(objective_spec)
        if (
            final_status is RunLifecycleStatus.COMPLETED
            and not permission_round_handled
            and final_reason
            not in {
                EngineStopReason.PERMISSION_DENIED,
                EngineStopReason.PERMISSION_RECOVERY_COMPLETED,
                EngineStopReason.VERIFIED_GOAL_ACHIEVED,
                EngineStopReason.PLANNER_ROUND_BUDGET,
            }
            and (
                final_reason is not EngineStopReason.PLANNER_COMPLETED
                or needs_auth_assessment(acc.incomplete_work)
            )
        ):
            # The synthesis gets the full reserve carved out of the overall deadline, even when
            # workers used all of the remaining work time (total run <= max_run + abandon grace).
            finalize_deadline = Deadline.after(
                None if run_seconds is None else reserve_s,
                clock=self._monotonic,
                label="finalize",
                request_timeout_s=constraints.request_timeout_s,
            )
            self._finalize_synthesis(
                acc=acc,
                objective_spec=objective_spec,
                run_id=effective_run_id,
                emit=emit,
                sink=_PlannerEventAdapter(emit, acc.round_index),
                stop_reason=final_reason,
                deadline=finalize_deadline,
                token=token,
            )
            notify_state()

        if not capture_failed() and token.is_cancelled():
            handle_cancel()  # cancellation during synthesis still settles as CANCELLED
        final_state = acc.build_state()
        ended_at = self._timestamp()
        if permission_window is not None:
            permission_window.close()
        settlement_store.collect_outputs(
            effective_run_id, objective_spec.criteria, acc.worker_artifacts, acc.snapshots
        )
        result = EngineRunResult(
            run_id=effective_run_id,
            objective=objective_spec,
            status=final_status,
            stop_reason=final_reason,
            state=final_state,
            vulnerabilities=tuple(acc.vulnerabilities),
            evidence_snapshots=tuple(acc.snapshots),
            worker_artifacts=dict(acc.worker_artifacts),
            skipped_intent_ids=tuple(acc.skipped_intent_ids),
            started_at=started_at,
            ended_at=ended_at,
            error=final_error,
            rounds_started=rounds_started,
            rounds_decided=len(acc.decisions),
            planner_failure=(
                planner_failure if final_reason is EngineStopReason.PLANNER_ROUND_BUDGET else None
            ),
        )
        with publication(settlement_store.path):
            decision = settlement_store.settle(
                effective_run_id,
                final_status.value,
                final_reason.value,
                unfinished=[
                    w.intent_id
                    for w in final_state.incomplete_work
                    if w.reason == "required_work_unfinished"
                ],
                coverage_unfinished=[
                    w.intent_id
                    for w in final_state.incomplete_work
                    if bola_assessment_active(final_state, objective_spec.objective)
                    and w.reason in {
                        "bola_candidate_unassessed",
                        "bola_post_lead_review",
                        "bola_inventory_unfinished",
                        "bola_inventory_partial",
                        "bola_candidate_limit",
                        "bola_inventory_secret_blocked",
                    }
                ],
            )
            result = replace(result, settlement=decision)
            if publish_result is not None:
                publish_result(result)
            emit(
                EngineEventType.ENGINE_RUN_FINISHED,
                status=final_status,
                stop_reason=final_reason,
                objective_outcome=decision["objective_outcome"],
                settlement=decision,
                incomplete_work=len(final_state.incomplete_work),
                synthesis_status=final_state.synthesis_status,
                rounds=final_state.round_index,
                intents_executed=final_state.intents_executed,
                steps_used=final_state.steps_used,
                tool_calls_used=final_state.tool_calls_used,
                vulnerabilities=len(acc.vulnerabilities),
                abandoned_intents=acc.abandoned_intents,
                error=final_error,
                **result.planner_diagnostics(),
            )
        settled.set()
        notify_state()
        return result

    def _handle_permission_denial(
        self,
        *,
        decision: PlannerDecision,
        spec: ObjectiveSpec,
        acc: _RunAccumulator,
        run_id: str,
        round_index: int,
        denial_seq: int,
        diagnostic: Mapping[str, Any],
        work_deadline: Deadline,
        work_step_limit: int,
        token: CancellationToken,
        emit: Callable[..., EngineEvent],
        state_lock: Lock,
        notify_state: Callable[[], None],
        permission_window: PermissionWindow | None,
    ) -> tuple[RunLifecycleStatus, EngineStopReason, str]:
        """One original round: independent pinned work, one revision, then original dependents."""
        acc.record_decision(decision)
        by_id = {item.id: item for item in decision.intents}
        mapping = decision.permission_intents
        valid_mapping = set(mapping) == set(range(len(decision.permission_requests))) and all(
            ids
            and all(
                identifier in by_id
                and decision.permission_requests[index]["tool"] in by_id[identifier].tools
                for identifier in ids
            )
            for index, ids in mapping.items()
        )
        blocked = (
            {identifier for ids in mapping.values() for identifier in ids}
            if valid_mapping
            else {item.id for item in decision.intents if item.tools}
        )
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

        def skip(item: IntentTask, reason: str) -> None:
            if item.id in skipped or item.id in scheduled:
                return
            skipped.add(item.id)
            acc.skipped_intent_ids.append(item.id)
            acc.add_incomplete(item.id, round_index, reason)
            emit(
                EngineEventType.INTENT_SKIPPED,
                round_index=round_index,
                intent_id=item.id,
                reason=reason,
            )

        def completed(identifier: str) -> bool:
            artifact = acc.worker_artifacts.get(identifier)
            return bool(
                artifact
                and artifact.result.stop_reason is StopReason.COMPLETED
                and artifact.result.final_text.strip()
                and not artifact.result.error
                and artifact.summary is not None
                and artifact.summary.stop_reason is StopReason.COMPLETED
                and not artifact.summary.error
                and not artifact.summary.tool_error_count
            )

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

        def schedule(items: tuple[IntentTask, ...]) -> _RoundOutcome | None:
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
                spec.constraints.max_total_intents - acc.intents_executed - acc.reserved_intents,
                spec.constraints.max_intents_per_round - len(scheduled),
            )
            fit = fit_intents_to_budget(
                items,
                remaining_intents=max(0, remaining_intents),
                remaining_steps=max(0, work_step_limit - acc.steps_used - acc.reserved_steps),
                remaining_tool_calls=max(
                    0,
                    spec.constraints.max_total_tool_calls
                    - acc.tool_calls_used
                    - acc.reserved_tool_calls,
                ),
            )
            for item in fit.dropped:
                skip(item, "budget")
            if not fit.kept:
                return None
            acc.reserve(
                len(fit.kept),
                sum(i.max_steps for i in fit.kept),
                sum(i.max_tool_calls for i in fit.kept),
            )
            scheduled.update(item.id for item in fit.kept)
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
                instruction_overrides={
                    item.id: item.instructions
                    + "\n\nVerified prerequisite outputs:\n"
                    + "\n".join(
                        f"[{dep}] {acc.worker_artifacts[dep].result.final_text}"
                        for dep in item.depends_on
                    )
                    for item in fit.kept
                    if item.depends_on
                },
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
        if code in {"gate_error", "gate_unavailable", "reviewer_unavailable"}:
            for item in decision.intents:
                skip(item, "permission_denied")
            return RunLifecycleStatus.FAILED, EngineStopReason.PERMISSION_DENIED, code
        eligible = (
            permission_window is not None
            and spec.constraints.max_permission_revisions == 1
            and not token.is_cancelled()
            and not work_deadline.insufficient()
            and valid_mapping
            and type(request_index) is int
            and code in {"invalid_url", "url_scope_rejected", "gate_denied", "request_revision"}
            and self._permission_recovery_gate is not None
            and callable(getattr(self._planner, "revise_permission", None))
            and all(identifier not in acc.worker_artifacts for identifier in mapping[request_index])
            and permission_window.open()
        )
        revision_done = Event()
        revision_result: dict[str, Any] = {}
        review_deadline = work_deadline.child(
            min(spec.constraints.planner_round_timeout_s or 300.0, 300.0),
            label="permission_review",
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
                    try:
                        approved = self._permission_recovery_gate(
                            tuple(batch),
                            lambda grant: permission_window.commit(token, review_deadline, grant),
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
                        revision_code = "approved" if approved else "gate_denied"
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
                    revision_result.update(
                        approved=revision_code == "approved",
                        code=revision_code,
                        candidate_hash=candidate_hash,
                        original_hash=source["original_hash"],
                    )
                    permission_window.record(
                        {
                            **source,
                            "status": revision_code,
                            "candidate_hash": candidate_hash,
                            "comparison": comparison,
                        }
                    )
                except Exception:
                    permission_window.record({**source, "status": "revision_failed"})
                finally:
                    revision_done.set()

            Thread(target=revise, daemon=True, name="permission-revision").start()

        independent_outcome = schedule(tuple(independent))
        if independent_outcome and independent_outcome.worker_failed:
            if permission_window is not None:
                permission_window.close()
            for item in decision.intents:
                if item.id in blocked or item in held:
                    skip(item, "input_unavailable" if item.depends_on else "permission_denied")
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
            if (
                revision_done.is_set()
                and not token.is_cancelled()
                and not review_deadline.insufficient()
            ):
                revision_code = revision_result.get("code", "revision_failed")
            if revision_done.is_set():
                emit(
                    EngineEventType.PERMISSION_DECISION,
                    round_index=round_index,
                    original_denial_seq=denial_seq,
                    original_hash=revision_result.get("original_hash", ""),
                    candidate_hash=revision_result.get("candidate_hash", ""),
                    approved=revision_code == "approved",
                    approval_mode=self._permission_approval_mode,
                    revision_status=(
                        "approved"
                        if revision_code == "approved"
                        else "discarded"
                        if revision_code == "discarded"
                        else "denied"
                        if revision_code in {"reviewer_declined", "gate_denied"}
                        else "failed"
                    ),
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
        if revision_result.get("code") in {
            "gate_error",
            "gate_unavailable",
            "reviewer_unavailable",
        }:
            for item in decision.intents:
                if item.id in blocked or item in held:
                    skip(item, "permission_denied")
            return (
                RunLifecycleStatus.FAILED,
                EngineStopReason.PERMISSION_DENIED,
                revision_result["code"],
            )

        approved = revision_code == "approved"
        if approved:
            pending = [item for item in decision.intents if item.id in blocked or item in held]
            while pending:
                ready = [item for item in pending if all(completed(dep) for dep in item.depends_on)]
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
                if token.is_cancelled():
                    return RunLifecycleStatus.CANCELLED, EngineStopReason.CANCELLED, token.reason
                if outcome and outcome.worker_failed:
                    for item in pending:
                        skip(item, "input_unavailable")
                    return (
                        RunLifecycleStatus.FAILED,
                        EngineStopReason.WORKER_FAILED,
                        outcome.failure_detail,
                    )
            for item in pending:
                skip(item, "input_unavailable")
        else:
            for item in decision.intents:
                if item.id in blocked or item in held:
                    skip(item, "input_unavailable" if item.depends_on else "permission_denied")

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
    ) -> None:
        """Assess existing results with at most one metered, tool-free call."""
        constraints = objective_spec.constraints
        rem_steps = constraints.max_total_steps - acc.steps_used - acc.reserved_steps
        finalize = getattr(self._planner, "finalize", None)
        status = SynthesisStatus.UNAVAILABLE
        text = ""
        detail = ""
        if not callable(finalize):
            detail = "planner does not support finalize"
        elif constraints.max_total_steps == 1:
            detail = "one-step budget allows only a planner decision"
        elif rem_steps < 1:
            detail = "no step budget remaining"
        else:
            bound = deadline if deadline is not None else Deadline(None, clock=self._monotonic)
            state_now = acc.build_state()

            def assess() -> tuple[str, ObjectiveOutcome | None]:
                result = finalize(
                    objective_spec,
                    state_now,
                    remaining_steps=rem_steps - 1,
                    event_sink=sink,
                    run_id=run_id,
                )
                # Older custom finalizers may supply only text.
                summary = result if isinstance(result, str) else getattr(result, "text", None)
                assessment = (
                    result.objective_outcome if isinstance(result, PlannerFinalization) else None
                )
                return summary.strip() if isinstance(summary, str) else "", assessment

            acc.record_planner_cost(1, 0)
            outcome, payload = self._call_bounded(assess, bound, token)
            status = SynthesisStatus.FAILED
            if isinstance(sink, _PlannerEventAdapter):
                sink.close()
            if outcome == "cancelled" or (token is not None and token.is_cancelled()):
                detail = "final synthesis stopped after cancellation"
            elif outcome == "timeout" or isinstance(payload, DeadlineExceeded) or bound.expired():
                detail = "final synthesis timed out (reserved time exhausted)"
            elif outcome == "error":
                detail = str(payload) or type(payload).__name__
            else:
                text, assessment = payload
                if text:
                    status = SynthesisStatus.COMPLETED
                    if (
                        assessment is ObjectiveOutcome.ACHIEVED
                        or assessment is ObjectiveOutcome.INCOMPLETE
                    ):
                        acc.assessed_outcome = assessment
                else:
                    detail = "final synthesis must contain a nonblank summary"
        acc.final_synthesis = text
        acc.synthesis_status = status
        emit(
            EngineEventType.FINAL_SYNTHESIS,
            round_index=acc.round_index,
            status=status,
            stop_reason=stop_reason,
            chars=len(text),
            detail=detail,
            text=text,
            assessed_outcome=acc.assessed_outcome,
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
    ) -> _RoundOutcome:
        """Respect same-round prerequisites while reusing the ordinary worker executor."""
        pending = list(intents)
        by_id = {item.id: item for item in intents}
        progressed = failed = timed_out = False
        failure_detail = ""

        def clean(identifier: str) -> bool:
            artifact = acc.worker_artifacts.get(identifier)
            return bool(
                artifact
                and artifact.result.stop_reason is StopReason.COMPLETED
                and artifact.result.final_text.strip()
                and not artifact.result.error
                and artifact.summary is not None
                and artifact.summary.stop_reason is StopReason.COMPLETED
                and not artifact.summary.error
                and not artifact.summary.tool_error_count
            )

        def skip(item: IntentTask, reason: str) -> None:
            acc.release_reservation(1, item.max_steps, item.max_tool_calls)
            acc.skipped_intent_ids.append(item.id)
            acc.add_incomplete(item.id, round_index, reason)
            emit(
                EngineEventType.INTENT_SKIPPED,
                round_index=round_index,
                intent_id=item.id,
                reason=reason,
            )

        while pending:
            if token.is_cancelled() or (failed and stop_on_worker_failure):
                for item in pending:
                    skip(item, "cancelled" if token.is_cancelled() else "skipped")
                break
            present = {item.id for item in pending}
            ready = [item for item in pending if not any(dep in present for dep in item.depends_on)]
            if not ready:
                for item in pending:
                    skip(item, "input_unavailable")
                break
            for item in ready:
                pending.remove(item)
            runnable: list[IntentTask] = []
            overrides: dict[str, str] = {}
            for item in ready:
                if any(
                    by_id.get(dep) is None or by_id[dep].inputs or not clean(dep)
                    for dep in item.depends_on
                ):
                    skip(item, "input_unavailable")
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
                if item.depends_on:
                    overrides[item.id] = (
                        item.instructions
                        + "\n\nVerified prerequisite outputs:\n"
                        + "\n".join(
                            f"[{dep}] {acc.worker_artifacts[dep].result.final_text}"
                            for dep in item.depends_on
                        )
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
                instruction_overrides=overrides,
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
        instruction_overrides: Mapping[str, str] | None = None,
    ) -> _RoundOutcome:
        work_deadline = deadline if deadline is not None else Deadline(None, clock=self._monotonic)
        for item in intents:
            emit(
                EngineEventType.INTENT_SCHEDULED,
                round_index=round_index,
                intent_id=item.id,
                intent=item.intent,
                target=item.target,
                tools=item.tools,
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
                emit(
                    EngineEventType.WORKER_EVENT,
                    round_index=round_index,
                    intent_id=item.id,
                    worker_run_id=str(payload.get("run_id", "")),
                    worker_event=payload,
                )

            try:
                with deadline_scope(work_deadline):
                    artifact = self._worker.execute_intent(
                        replace(item, instructions=instruction_overrides[item.id])
                        if instruction_overrides and item.id in instruction_overrides
                        else item,
                        run_id=run_id,
                        round_index=round_index,
                        event_callback=on_worker_event,
                        cancel_check=token.is_cancelled,
                    )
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
                remaining = work_deadline.remaining()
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
                acc.skipped_intent_ids.append(item.id)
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
            made_progress = acc.record_summary(item, summary, artifact.masked_transactions)
            if summary.progressed is not made_progress:
                summary = replace(summary, progressed=made_progress)
                acc.summaries[-1] = summary
            artifact = replace(artifact, summary=summary)
            acc.worker_artifacts[item.id] = artifact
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


def _only_tool_errors(summary: IntentExecutionSummary) -> bool:
    """Tool activity happened, at least one tool errored, and nothing useful came out."""
    return (
        summary.tool_error_count > 0
        and not summary.findings
        and not any(act.status is ToolStatus.OK for act in summary.tool_activities)
    )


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
    acc: Any, spec: ObjectiveSpec, round_index: int, blocker: str
) -> None:
    if not bola_assessment_active(acc.build_state(), spec.objective):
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
        acc.build_state(), spec.objective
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
            tuple(item.tools),
        )
        for item in intents
    )


def _clean_http_target(raw_url: str) -> tuple[str, str, int, str] | None:
    """Compare the actual scheme, host, port and path, excluding probe query values."""
    if not isinstance(raw_url, str):
        return None
    try:
        parsed = urlsplit(raw_url.strip())
        scheme = parsed.scheme.lower()
        if (
            scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        return None
    return scheme, parsed.hostname.lower(), port, parsed.path.rstrip("/") or "/"


def _query_values(raw_url: str) -> dict[str, tuple[str, ...]] | None:
    if _clean_http_target(raw_url) is None:
        return None
    try:
        query = urlsplit(raw_url).query
        return {
            key: tuple(values) for key, values in parse_qs(query, keep_blank_values=True).items()
        }
    except ValueError:
        return None


def _has_same_worker_get_query_probe(
    *,
    summary: IntentExecutionSummary,
    candidate: XssInputCandidate,
    finding: Finding,
    successful_ids: set[str],
    masked_transactions: Mapping[str, Mapping[str, Any]],
) -> bool:
    """Bind a GET/query finding to a changed parameter in captured baseline/probe traffic."""
    if candidate.method != "GET" or candidate.location != "query":
        return False
    target = _clean_http_target(candidate.url)
    if target is None:
        return False
    parameter = candidate.parameter

    eligible: dict[str, dict[str, tuple[str, ...]]] = {}
    for call_id, record in masked_transactions.items():
        if call_id not in successful_ids or not isinstance(record, Mapping):
            continue
        request = record.get("request")
        response = record.get("response")
        execution = record.get("execution")
        if (
            record.get("run_id") != summary.worker_run_id
            or record.get("transaction_id") != call_id
            or not isinstance(request, Mapping)
            or not isinstance(response, Mapping)
            or not isinstance(execution, Mapping)
            or request.get("method") != "GET"
            or type(response.get("status")) is not int
            or not 200 <= response["status"] < 300
            or execution.get("error") is not None
            or execution.get("timeout") is not False
        ):
            continue
        request_url = request.get("url")
        if _clean_http_target(request_url) != target:
            continue
        query = _query_values(request_url)
        if query is None or len(query.get(parameter, ())) != 1:
            continue
        eligible[call_id] = query

    # The reflected verifier records baseline, then probe, then browser evidence.
    # Its Finding.target deliberately omits the query, so only the referenced
    # HTTP transaction order and actual captured queries can identify the probe.
    evidenced_http_ids = [ref.call_id for ref in finding.evidence if ref.call_id in eligible]
    for probe_index in range(1, len(evidenced_http_ids)):
        probe_id = evidenced_http_ids[probe_index]
        probe_query = eligible[probe_id]
        probe_other = {key: val for key, val in probe_query.items() if key != parameter}
        for baseline_id in evidenced_http_ids[:probe_index]:
            baseline_query = eligible[baseline_id]
            baseline_other = {key: val for key, val in baseline_query.items() if key != parameter}
            if (
                baseline_other == probe_other
                and baseline_query[parameter] != probe_query[parameter]
            ):
                return True
    return False


def _assess_xss_candidate(
    intent: IntentTask,
    summary: IntentExecutionSummary,
    candidate: XssInputCandidate | None,
    masked_transactions: Mapping[str, Mapping[str, Any]],
) -> XssCandidateAssessment:
    """Adopt only a same-worker XSS finding with a matching target and successful evidence."""
    unverified = XssCandidateAssessment(
        candidate_id=intent.candidate_id,
        intent_id=intent.id,
        worker_run_id=summary.worker_run_id,
        verdict=Verdict.REVIEW,
        reason_code="XSS_CANDIDATE_UNVERIFIED",
    )
    if candidate is None or summary.intent_id != intent.id:
        return unverified
    clean_target = _clean_http_target(candidate.url)
    if clean_target is None:
        return unverified
    successful_ids = {
        activity.call_id for activity in summary.tool_activities if activity.status is ToolStatus.OK
    } & set(summary.evidence_ids)
    matched: list[Finding] = []
    for finding in summary.findings:
        refs = tuple(ref.call_id for ref in finding.evidence)
        if (
            finding.check != "xss"
            or not isinstance(finding.verdict, Verdict)
            or _clean_http_target(finding.target) != clean_target
            or not refs
            or any(not call_id or call_id not in successful_ids for call_id in refs)
        ):
            continue
        if finding.verdict in {Verdict.PASS, Verdict.FAIL} and not _has_same_worker_get_query_probe(
            summary=summary,
            candidate=candidate,
            finding=finding,
            successful_ids=successful_ids,
            masked_transactions=masked_transactions,
        ):
            continue
        matched.append(finding)
    if not matched or len({finding.verdict for finding in matched}) != 1:
        return unverified
    selected = matched[-1]
    return XssCandidateAssessment(
        candidate_id=intent.candidate_id,
        intent_id=intent.id,
        worker_run_id=summary.worker_run_id,
        verdict=selected.verdict,
        reason_code=selected.reason_code or "XSS_CANDIDATE_FINDING",
        evidence_call_ids=tuple(dict.fromkeys(ref.call_id for ref in selected.evidence)),
    )


def unconfirmed_required_work(spec, artifacts, incomplete_work):
    """Required work with no independently identifiable clean worker completion."""
    incomplete_ids = {w.intent_id for w in incomplete_work}
    completed_ids = {
        intent_id
        for intent_id, artifact in artifacts.items()
        if (s := artifact.summary) is not None
        and s.intent_id == intent_id == artifact.intent_id
        and artifact.result.stop_reason is StopReason.COMPLETED
        and s.stop_reason is StopReason.COMPLETED
        and not (artifact.result.error or s.error or s.tool_error_count)
        and intent_id not in incomplete_ids
        and all(a.status is ToolStatus.OK for a in s.tool_activities)
    }
    return [work for work, ids in spec.required_work.items() if completed_ids.isdisjoint(ids)]


class _RunAccumulator:
    """Owns incremental ExplorationState, VulnerabilityRecord, and EvidenceSnapshot updates."""

    def __init__(self, run_id: str, spec: ObjectiveSpec) -> None:
        self.run_id = run_id
        self.round_index = 0
        self.steps_used = 0
        self.tool_calls_used = 0
        self.planner_steps_used = 0
        self.planner_tool_calls_used = 0
        self.intents_executed = 0
        self.reserved_intents = 0
        self.reserved_steps = 0
        self.reserved_tool_calls = 0
        self.no_progress_rounds = 0
        self.last_no_progress_candidates: tuple[tuple[Any, ...], ...] | None = None
        self.decisions: list[PlannerDecision] = []
        self.summaries: list[IntentExecutionSummary] = []
        self.assets: list[DiscoveredAsset] = []
        self.nodes: list[ExplorationNode] = []
        self.edges: list[ExplorationEdge] = []
        self.activity: list[ActivityRecord] = []
        self.findings: list[Finding] = []
        self.vulnerabilities: list[VulnerabilityRecord] = []
        self.snapshots: list[EvidenceSnapshot] = []
        self.worker_artifacts: dict[str, WorkerExecutionArtifact] = {}
        self.skipped_intent_ids: list[str] = []
        self.active_intent_ids: set[str] = set()
        self.incomplete_work: list[IncompleteWork] = []
        self.final_synthesis = ""
        self.synthesis_status = SynthesisStatus.NOT_ATTEMPTED
        self.assessed_outcome: ObjectiveOutcome | None = None
        # Diagnostics only (not part of ExplorationState): work abandoned on a deadline and what
        # arrived from it later.
        self.abandoned_intents = 0
        self.late_results_discarded = 0
        self.late_events_dropped = 0

        self._seen_assets: set[tuple[str, str]] = set()
        self.input_candidates: list[XssInputCandidate] = []
        self._seen_input_candidate_ids: set[str] = set()
        self.candidate_assessments: list[XssCandidateAssessment] = []
        self.bola_candidates: list[BolaApiCandidate] = []
        self._seen_bola_candidate_ids: set[str] = set()
        self._seen_nodes: set[str] = set()
        self._seen_edges: set[tuple[str, str, str]] = set()
        self._seen_text_signatures: set[tuple[str, str]] = set()
        self._seen_tool_observations: set[tuple[str, str, str]] = set()
        self._seen_transactions: set[tuple[str, str]] = set()
        self._seen_finding_signatures: set[tuple[str, str, str, str, str]] = set()

        objective_node = f"objective:{run_id}"
        self._add_node(
            ExplorationNode(
                node_id=objective_node,
                kind="objective",
                label=spec.objective,
                metadata=to_jsonable(spec.scope),
            )
        )
        for url in spec.scope.target_urls:
            self._add_asset(
                DiscoveredAsset(kind="target", value=url, source_intent_id="scope"),
                parent_node=objective_node,
                relation="seeded",
            )

    def reserve(self, intents: int, steps: int, tool_calls: int) -> None:
        self.reserved_intents += intents
        self.reserved_steps += steps
        self.reserved_tool_calls += tool_calls

    def release_reservation(self, intents: int, steps: int, tool_calls: int) -> None:
        self.reserved_intents = max(0, self.reserved_intents - intents)
        self.reserved_steps = max(0, self.reserved_steps - steps)
        self.reserved_tool_calls = max(0, self.reserved_tool_calls - tool_calls)

    def _add_node(self, node: ExplorationNode) -> None:
        if node.node_id not in self._seen_nodes:
            self._seen_nodes.add(node.node_id)
            self.nodes.append(node)

    def _add_edge(self, source_id: str, target_id: str, relation: str) -> None:
        key = (source_id, target_id, relation)
        if key not in self._seen_edges:
            self._seen_edges.add(key)
            self.edges.append(ExplorationEdge(source_id, target_id, relation))

    def _add_asset(self, asset: DiscoveredAsset, *, parent_node: str, relation: str) -> bool:
        key = (asset.kind, asset.value)
        node_id = f"asset:{asset.kind}:{asset.value}"
        self._add_node(ExplorationNode(node_id=node_id, kind="asset", label=asset.value))
        self._add_edge(parent_node, node_id, relation)
        if key in self._seen_assets:
            return False
        self._seen_assets.add(key)
        self.assets.append(asset)
        return True

    def add_incomplete(
        self,
        intent_id: str,
        round_index: int,
        reason: str,
        detail: str = "",
        tool_error_count: int = 0,
    ) -> None:
        self.incomplete_work.append(
            IncompleteWork(intent_id, round_index, reason, detail[:300], tool_error_count)
        )

    def review_required_work(self, spec: ObjectiveSpec) -> None:
        """Record unmet obligations at settlement; never schedule work from this review."""
        if not spec.required_work:
            return
        for work_id in unconfirmed_required_work(spec, self.worker_artifacts, self.incomplete_work):
            self.add_incomplete(
                work_id,
                self.round_index,
                "required_work_unfinished",
                "No clean completion recorded for: " + ", ".join(spec.required_work[work_id]),
            )

    def record_planner_cost(self, steps: int, tool_calls: int) -> None:
        self.planner_steps_used += steps
        self.planner_tool_calls_used += tool_calls
        self.steps_used += steps
        self.tool_calls_used += tool_calls

    def record_planner_usage(self, decision: PlannerDecision) -> None:
        """Charge the planner's own steps/tool calls (once per decision)."""
        self.round_index = max(self.round_index, decision.round_index)
        self.record_planner_cost(decision.planner_steps, decision.planner_tool_calls)

    def record_decision(self, decision: PlannerDecision) -> None:
        """Record the EFFECTIVE decision (post-fit intents) in state and the exploration graph."""
        self.decisions.append(decision)
        objective_node = f"objective:{self.run_id}"
        for item in decision.intents:
            intent_node = f"intent:{item.id}"
            self._add_node(
                ExplorationNode(
                    node_id=intent_node,
                    kind="intent",
                    label=item.intent,
                    metadata={
                        "round": decision.round_index,
                        "target": item.target,
                        "candidate_id": item.candidate_id,
                    },
                )
            )
            self._add_edge(objective_node, intent_node, "scheduled")
            if item.candidate_id in self._seen_input_candidate_ids:
                self._add_edge(
                    f"input_candidate:{item.candidate_id}", intent_node, "selected_for_assessment"
                )
            if item.target:
                self._add_asset(
                    DiscoveredAsset(kind="target", value=item.target, source_intent_id=item.id),
                    parent_node=intent_node,
                    relation="targeted",
                )

    def record_summary(
        self,
        intent: IntentTask,
        summary: IntentExecutionSummary,
        masked_transactions: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> bool:
        self.steps_used += summary.steps
        self.tool_calls_used += summary.tool_calls
        self.intents_executed += 1
        self.summaries.append(summary)

        intent_node = f"intent:{intent.id}"
        new_assets = False
        for value in summary.discovered_assets:
            kind = "url" if value.startswith(("http://", "https://")) else "asset"
            if self._add_asset(
                DiscoveredAsset(kind=kind, value=value, source_intent_id=intent.id),
                parent_node=intent_node,
                relation="observed",
            ):
                new_assets = True

        new_input_candidates = False
        for candidate in summary.discovered_input_candidates:
            candidate_node = f"input_candidate:{candidate.candidate_id}"
            self._add_node(
                ExplorationNode(
                    node_id=candidate_node,
                    kind="input_candidate",
                    label=f"{candidate.method} {candidate.location}:{candidate.parameter}",
                    metadata={"url": candidate.url},
                )
            )
            self._add_edge(intent_node, candidate_node, "discovered")
            if candidate.candidate_id in self._seen_input_candidate_ids:
                continue
            self._seen_input_candidate_ids.add(candidate.candidate_id)
            self.input_candidates.append(candidate)
            new_input_candidates = True

        for candidate in summary.discovered_bola_candidates:
            if candidate.candidate_id in self._seen_bola_candidate_ids:
                continue
            self._seen_bola_candidate_ids.add(candidate.candidate_id)
            self.bola_candidates.append(candidate)
            new_assets = True

        if intent.candidate_id:
            selected_candidate = next(
                (
                    item
                    for item in self.input_candidates
                    if item.candidate_id == intent.candidate_id
                ),
                None,
            )
            self.candidate_assessments.append(
                _assess_xss_candidate(
                    intent, summary, selected_candidate, masked_transactions or {}
                )
            )

        new_observations = False
        for act in summary.tool_activities:
            self.activity.append(
                ActivityRecord(
                    round_index=summary.round_index,
                    intent_id=summary.intent_id,
                    worker_run_id=summary.worker_run_id,
                    action=act.tool_name,
                    status=act.status.value,
                    detail=act.preview[:200],
                )
            )
            if act.status is ToolStatus.OK:
                obs_sig = (act.tool_name, act.target.strip(), act.preview.strip())
                if obs_sig not in self._seen_tool_observations:
                    self._seen_tool_observations.add(obs_sig)
                    new_observations = True

        login_failures = [
            act
            for act in summary.tool_activities
            if act.tool_name == "browser_login" and act.status is not ToolStatus.OK
        ]
        if login_failures:
            self.add_incomplete(
                intent.id,
                summary.round_index,
                "authentication_failed",
                login_failures[-1].preview or "browser login did not complete",
                len(login_failures),
            )

        new_transactions = False
        for transaction_id in summary.transaction_ids:
            tx_sig = (summary.worker_run_id, transaction_id)
            if tx_sig not in self._seen_transactions:
                self._seen_transactions.add(tx_sig)
                new_transactions = True
        if not summary.tool_activities:
            self.activity.append(
                ActivityRecord(
                    round_index=summary.round_index,
                    intent_id=summary.intent_id,
                    worker_run_id=summary.worker_run_id,
                    action="worker_finish",
                    status=summary.stop_reason.value,
                    detail=summary.error or summary.final_text[:200],
                )
            )

        new_findings = False
        for finding in summary.findings:
            sig = (
                finding.check,
                finding.verdict.value,
                finding.target,
                finding.reason_code,
                finding.title,
            )
            if sig not in self._seen_finding_signatures:
                self._seen_finding_signatures.add(sig)
                new_findings = True

        novel_text = False
        text_sig = (summary.target.strip(), summary.final_text.strip())
        if text_sig[1] and text_sig not in self._seen_text_signatures:
            self._seen_text_signatures.add(text_sig)
            novel_text = True

        if summary.tool_error_count and _only_tool_errors(summary):
            if not login_failures:
                self.add_incomplete(
                    intent.id,
                    summary.round_index,
                    "tool_errors",
                    summary.error or f"{summary.tool_error_count} tool error(s), no useful output",
                    summary.tool_error_count,
                )
            return False
        if summary.stop_reason is not StopReason.COMPLETED:
            self.add_incomplete(
                intent.id,
                summary.round_index,
                "timeout" if summary.stop_reason is StopReason.TIMEOUT else "worker_stopped",
                summary.error or summary.stop_reason.value,
                summary.tool_error_count,
            )
        progressed = (
            new_findings
            or new_transactions
            or new_assets
            or new_input_candidates
            or new_observations
            or novel_text
        )
        if not progressed and summary.stop_reason is StopReason.COMPLETED:
            candidate = summary.target.strip() or summary.intent.strip()
            self.add_incomplete(
                intent.id,
                summary.round_index,
                "no_progress",
                (
                    f"candidate produced no new evidence: {candidate}"
                    if candidate
                    else "candidate produced no new evidence"
                ),
                summary.tool_error_count,
            )
        return progressed

    def record_findings_and_snapshots(
        self,
        intent: IntentTask,
        artifact: WorkerExecutionArtifact,
        *,
        revalidator: VulnerabilityRevalidator | None,
    ) -> list[VulnerabilityRecord]:
        created: list[VulnerabilityRecord] = []
        intent_node = f"intent:{intent.id}"
        for idx, finding in enumerate(artifact.result.findings):
            self.findings.append(finding)
            finding_node = f"finding:{artifact.worker_run_id}:{idx}"
            self._add_node(
                ExplorationNode(
                    node_id=finding_node,
                    kind="finding",
                    label=f"{finding.check} [{finding.verdict.value}] {finding.title}",
                    metadata={"target": finding.target, "reason_code": finding.reason_code},
                )
            )
            self._add_edge(intent_node, finding_node, "reported")

            finding_snaps: list[EvidenceSnapshot] = []
            for ref in finding.evidence:
                tx = artifact.masked_transactions.get(ref.call_id)
                snap = EvidenceSnapshot(
                    snapshot_id=f"snap-{artifact.worker_run_id[:8]}-{len(self.snapshots) + 1}",
                    run_id=self.run_id,
                    intent_id=intent.id,
                    worker_run_id=artifact.worker_run_id,
                    call_id=ref.call_id,
                    transaction_id=ref.call_id if tx is not None else "",
                    finding_check=finding.check,
                    finding_target=finding.target,
                    note=ref.note,
                    field=ref.field,
                    quote=ref.quote,
                    masked_transaction=copy.deepcopy(dict(tx)) if tx is not None else {},
                )
                self.snapshots.append(snap)
                finding_snaps.append(snap)

            status = {
                Verdict.FAIL: VulnerabilityStatus.OPEN,
                Verdict.REVIEW: VulnerabilityStatus.REVIEW,
                Verdict.PASS: VulnerabilityStatus.PASSED,
            }[finding.verdict]
            record = VulnerabilityRecord(
                vulnerability_id=f"vuln-{self.run_id[:8]}-{len(self.vulnerabilities) + 1}",
                run_id=self.run_id,
                intent_id=intent.id,
                worker_run_id=artifact.worker_run_id,
                finding=finding,
                status=status,
                snapshot_ids=tuple(s.snapshot_id for s in finding_snaps),
            )
            if revalidator is not None:
                reval = revalidator.revalidate(record, finding_snaps)
                record = replace(record, revalidation_status=reval.status)
            self.vulnerabilities.append(record)
            created.append(record)
        return created

    def build_state(self) -> ExplorationState:
        return ExplorationState(
            run_id=self.run_id,
            round_index=self.round_index,
            steps_used=self.steps_used,
            tool_calls_used=self.tool_calls_used,
            planner_steps_used=self.planner_steps_used,
            planner_tool_calls_used=self.planner_tool_calls_used,
            intents_executed=self.intents_executed,
            no_progress_rounds=self.no_progress_rounds,
            decisions=tuple(self.decisions),
            summaries=tuple(self.summaries),
            assets=tuple(self.assets),
            input_candidates=tuple(self.input_candidates),
            candidate_assessments=tuple(self.candidate_assessments),
            bola_candidates=tuple(self.bola_candidates),
            nodes=tuple(self.nodes),
            edges=tuple(self.edges),
            activity=tuple(self.activity),
            findings=tuple(self.findings),
            incomplete_work=tuple(self.incomplete_work),
            final_synthesis=self.final_synthesis,
            synthesis_status=self.synthesis_status,
            assessed_outcome=self.assessed_outcome,
        )
