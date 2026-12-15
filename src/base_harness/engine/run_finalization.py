"""Finalize synthesis, publish settlement, and seal the public run state."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any

from base_harness.contracts import ContractEvaluation, ContractRunner
from base_harness.deadline import Clock, Deadline, DeadlineExceeded
from base_harness.intent_context import (
    ExclusionState,
    IntentContextConflict,
    IntentContextStore,
    LineageContractError,
    SnapshotFault,
)
from base_harness.protocols import EventSink, IntentPlanner, LineageHost, LineageOps
from base_harness.redaction import sanitize_output
from base_harness.settlement import CONTRACT_PRODUCER, SettlementStore
from base_harness.types import (
    AssurancePolicy,
    EngineEvent,
    EngineEventType,
    EngineRunResult,
    EngineStopReason,
    EventType,
    ExplorationState,
    ObjectiveOutcome,
    ObjectiveSpec,
    PlannerFinalization,
    RunLifecycleStatus,
    SynthesisStatus,
    needs_auth_assessment,
    to_jsonable,
)
from base_harness.verdict_tiers import accepted_evidence_ids

from .lineage import LINEAGE_UNAVAILABLE, fault_name
from .permissions import CancellationToken, PermissionWindow
from .round_state import RoundLoopState
from .run_events import RunEvents, _PlannerEventAdapter
from .run_state import SUPERSESSION_RULE, _RunAccumulator

# Limits on which a run that held its COMPLETE for the final REVIEW sweep keeps that COMPLETE's
# outcome, when the sweep spent what the closing planner round needed (ENH-02 review BLOCK 3).
_SWEEP_FALLBACK_REASONS = frozenset({
    EngineStopReason.MAX_TOTAL_INTENTS, EngineStopReason.MAX_TOTAL_STEPS,
    EngineStopReason.MAX_TOTAL_TOOL_CALLS, EngineStopReason.MAX_ROUNDS,
})
# The same, for a sweep round that went through permission recovery: recovery ends the run
# after its waves, whether they ran, were denied or did not finish (a deadline or failure
# still ends the run on its own cause).
_SWEEP_RECOVERY_FALLBACK_REASONS = frozenset({
    EngineStopReason.PERMISSION_RECOVERY_COMPLETED, EngineStopReason.PERMISSION_DENIED,
})


def restore_sweep_outcome(state: RoundLoopState) -> EngineStopReason | None:
    """Carry forward the opening COMPLETE when the sweep consumed the closing round."""
    if (
        state.sweep_held_outcome is not None and state.planner_terminal_outcome is None
        and state.final_status is RunLifecycleStatus.COMPLETED
        and state.final_reason in (
            _SWEEP_FALLBACK_REASONS | _SWEEP_RECOVERY_FALLBACK_REASONS
            if state.permission_round_handled else _SWEEP_FALLBACK_REASONS
        )
    ):
        # BLOCK 3 (ENH-02 review): the sweep spent a limit the closing round needed, or a
        # sweep round went through permission recovery (which ends the run), so the
        # planner could not declare complete again. Without the sweep the run would have
        # ended on the COMPLETE that started it; that decision stays the run's outcome
        # instead of being lost. final_error keeps the recovery's own diagnostic.
        physical_stop_reason = state.final_reason
        state.final_reason = EngineStopReason.PLANNER_COMPLETED
        state.planner_terminal_outcome = state.sweep_held_outcome
        return physical_stop_reason
    return None


def finalize_run(
    *,
    state: RoundLoopState,
    physical_stop_reason: EngineStopReason | None,
    acc: _RunAccumulator,
    objective_spec: ObjectiveSpec,
    effective_run_id: str,
    token: CancellationToken,
    events: RunEvents,
    permission_window: PermissionWindow | None,
    publish_result: Callable[[EngineRunResult], None] | None,
    settlement_store: SettlementStore,
    synthesize: Callable[..., None],
    timestamp: Callable[[], str],
    monotonic: Clock,
    capture_failed: Callable[[], bool],
    capture_keys: Callable[[], tuple[str, ...]],
    handle_cancel: Callable[[], None],
    sweep_exclusion: Callable[[str], ExclusionState | None],
    lineage_store: IntentContextStore | None,
    lineage_ops: LineageOps,
    lineage_host: LineageHost | None,
    lineage_origins: tuple[str, ...],
    assurance_policy: AssurancePolicy | None,
    contract_runner: ContractRunner | None,
    checklist: Mapping[str, Any] | None,
    coverage_receipts: Callable[[], dict[str, Any] | None],
    coverage_settlement: Callable[[ExplorationState], dict[str, Any]],
) -> EngineRunResult:
    # The synthesis and terminal events are delivered only after their public replay
    # inputs are durable. Planner telemetry still goes straight to the live sink.
    terminal: list[tuple[EngineEventType | str, dict[str, Any]]] = []

    def defer(event, **kwargs):
        terminal.append((event, kwargs))

    notify_state = events.notify_state
    constraints = objective_spec.constraints
    run_seconds = constraints.max_run_seconds
    reserve_s = constraints.finalize_reserve_s
    lineage_finalize_ready = False
    lineage_unavailable = LINEAGE_UNAVAILABLE + SnapshotFault.MISSING.value
    if lineage_store is not None:
        # Section 5.6: once after the loop, whatever ended it. A fault makes lineage
        # unavailable for finalize; it is recorded under its name and alters no settlement.
        try:
            lineage_ops.seal_round(
                lineage_store, acc, through_round=acc.round_index, host=lineage_host,
                known_secrets=capture_keys(), cancelled=token.is_cancelled(),
            )
            lineage_finalize_ready = True
        except (LineageContractError, IntentContextConflict) as exc:
            text = LINEAGE_UNAVAILABLE + fault_name(exc)
            state.final_error = f"{state.final_error}; {text}" if state.final_error else text
            lineage_unavailable = text

    def finalize_lineage() -> dict[str, Any] | str:
        """Seal (a no-op after the post-loop seal) and issue the finalize input. A string is
        the lineage fault text: the finalize input is unavailable, so is the synthesis."""
        if lineage_store is None:
            return {}
        if not lineage_finalize_ready:
            return lineage_unavailable
        try:
            lineage_ops.seal_round(
                lineage_store, acc, through_round=acc.round_index, host=lineage_host,
                known_secrets=capture_keys(), cancelled=token.is_cancelled(),
            )
            round_input, handoff = lineage_ops.issue_round(
                lineage_store, acc, round_index=acc.round_index + 1, host=lineage_host,
                origins=lineage_origins,
            )
            acc.refresh_supersession(round_input)
        except (LineageContractError, IntentContextConflict) as exc:
            text = LINEAGE_UNAVAILABLE + fault_name(exc)
            state.final_error = f"{state.final_error}; {text}" if state.final_error else text
            return text
        return {"intent_context": round_input, "lineage_handoff": handoff}

    if state.final_status is RunLifecycleStatus.COMPLETED:
        acc.review_required_work(objective_spec)
    if (
        state.final_status is RunLifecycleStatus.COMPLETED
        and not state.permission_round_handled
        and state.final_reason
        not in {
            EngineStopReason.PERMISSION_DENIED,
            EngineStopReason.PERMISSION_RECOVERY_COMPLETED,
            EngineStopReason.VERIFIED_GOAL_ACHIEVED,
            EngineStopReason.PLANNER_ROUND_BUDGET,
        }
        and (
            state.final_reason is not EngineStopReason.PLANNER_COMPLETED
            or needs_auth_assessment(acc.incomplete_work)
        )
    ):
        # The synthesis gets the full reserve carved out of the overall deadline, even when
        # workers used all of the remaining work time (total run <= max_run + abandon grace).
        finalize_deadline = Deadline.after(
            None if run_seconds is None else reserve_s,
            clock=monotonic,
            label="finalize",
            request_timeout_s=constraints.request_timeout_s,
        )
        synthesize(
            acc=acc,
            objective_spec=objective_spec,
            run_id=effective_run_id,
            emit=defer,
            sink=_PlannerEventAdapter(events.emit, acc.round_index, acc.token_usage),
            stop_reason=state.final_reason,
            deadline=finalize_deadline,
            token=token,
            **({"lineage": finalize_lineage} if lineage_store is not None else {}),
        )
        notify_state()

    if token._close_for_settlement(capture_failed):
        handle_cancel()
    final_state = acc.build_state()
    ended_at = timestamp()
    if permission_window is not None:
        permission_window.close()
    contract_declared = any(
        rule.producer == CONTRACT_PRODUCER for rule in objective_spec.criteria.rules
    )
    contract_evaluation: ContractEvaluation | None = None
    contract_payload: Mapping[str, Any] | None = None
    if contract_declared and contract_runner is not None:
        # Graded once, after every worker ended and before settlement pins its cutoff, from
        # the persisted traffic rows only. A reader failure leaves the receipts unwritten,
        # so the settlement marks the contract rules unverified (never a silent pass).
        try:
            evaluation = contract_runner.evaluate(effective_run_id)
            evaluation.receipts()  # the receipt budget is checked before anything is kept
            contract_payload = evaluation.public()
            contract_evaluation = evaluation
        except Exception:
            contract_evaluation = None
            contract_payload = {
                "catalog_id": contract_runner.catalog.catalog_id,
                "catalog_sha256": contract_runner.catalog.sha256,
                "planner_claim": contract_runner.catalog.planner_claim,
                "error": "contract_evaluation_unavailable",
                "item_count": len(contract_runner.catalog.items),
                "summary": {},
                "items": [],
            }
    supersession = ()
    if lineage_store is not None and assurance_policy is not None and len(acc.vulnerabilities) >= 2:
        exclusion = sweep_exclusion(effective_run_id) if lineage_finalize_ready else None
        supersession = (
            acc.report_supersession(lineage_store, exclusion) if exclusion is not None else None
        )
    # The seal: one decision for the result state, its artifacts, its error, the finish
    # event and the last snapshot. FAILED, a suspended refresh or a closed policy give the
    # failure projection (Iter43 3.3).
    state.final_error = acc.seal_release(state.final_status, state.final_error).error
    result = EngineRunResult(
        run_id=effective_run_id,
        objective=objective_spec,
        status=state.final_status,
        stop_reason=state.final_reason,
        # Published views carry finalized findings only; the workers' own findings stayed
        # with the accumulator as the private settlement input.
        state=acc.build_public_state(),
        vulnerabilities=tuple(acc.vulnerabilities),
        evidence_snapshots=tuple(acc.snapshots),
        worker_artifacts=acc.public_worker_artifacts(),
        skipped_intent_ids=tuple(acc.skipped_intent_ids),
        started_at=state.started_at,
        ended_at=ended_at,
        error=state.final_error,
        rounds_started=state.rounds_started,
        rounds_decided=len(acc.decisions),
        planner_failure=(
            state.planner_failure
            if state.final_reason is EngineStopReason.PLANNER_ROUND_BUDGET else None
        ),
        contract=contract_payload,
        assurance_policy=assurance_policy,
        checklist=checklist,
        token_usage=acc.token_usage.report(),
        token_usage_by_round=acc.token_usage.report_by_round(),
        supersession=supersession or (),
        supersession_unavailable=supersession is None,
        physical_stop_reason=(
            physical_stop_reason
            if state.final_reason is EngineStopReason.PLANNER_COMPLETED else None
        ),
    )
    file_download_goal = any(
        rule.producer == "file_download_verifier"
        for rule in objective_spec.criteria.rules
    )
    inputs = dict(
        status=state.final_status.value,
        stop_reason=state.final_reason.value,
        planner_outcome=(
            state.planner_terminal_outcome
            if state.final_reason is EngineStopReason.PLANNER_COMPLETED
            else None
        ),
        unfinished=[
            w.intent_id
            for w in final_state.incomplete_work
            if w.reason == "required_work_unfinished"
        ],
        # A file-download goal is unmet while any work is incomplete; this is not
        # required_work, so it settles under its own reason.
        file_download_unfinished=[
            w.intent_id
            for w in final_state.incomplete_work
            if file_download_goal and w.reason != "required_work_unfinished"
        ],
        **coverage_settlement(final_state),
        **(
            {
                # The engine's values are checked against settlement's own replay of the
                # receipts; they never replace it.
                "contract_unfinished": (
                    contract_evaluation.unfinished()
                    if contract_evaluation is not None else None
                ),
                "contract_planner_claim": (
                    contract_runner.catalog.planner_claim
                    if contract_runner is not None else None
                ),
                "contract_counts": (
                    contract_evaluation.summary()
                    if contract_evaluation is not None else None
                ),
            }
            if contract_declared else {}
        ),
    )
    with settlement_store.prepare_finalization(effective_run_id, inputs) as batch:
        settlement_store.collect_outputs(
            effective_run_id, objective_spec.criteria, acc.worker_artifacts, acc.snapshots,
            # Tier-aware runs pin the evidence inventory to the accepted collection, so a
            # report-only finding row cannot add to or remove from a settlement receipt.
            evidence_membership=(
                None if assurance_policy is None
                else accepted_evidence_ids(acc.worker_artifacts)
            ),
            contract=(
                None if contract_evaluation is None else {
                    artifact: (contract_evaluation.catalog.sha256, rows)
                    for artifact, rows in contract_evaluation.receipts().items()
                }
            ),
            coverage=coverage_receipts(), proposed=batch["proposed"],
        )
        decision = settlement_store._settle(
            effective_run_id, _proposed=batch["proposed"], **inputs,
        )
        batch["decision"] = decision
        result = replace(result, settlement=decision)
        if publish_result is not None:
            publish_result(result)
        for link in result.supersession:
            if link.relation == "settled":
                defer(EventType.FINDING_SUPERSEDED.value, superseded=link.superseded_id,
                     by=link.by_id, relation=link.relation, match=link.match,
                     rule=SUPERSESSION_RULE)
        defer(
            EngineEventType.ENGINE_RUN_FINISHED,
            status=state.final_status,
            stop_reason=state.final_reason,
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
            error=state.final_error,
            **result.planner_diagnostics(),
        )
        batch["events"] = []
        for offset, (event, kwargs) in enumerate(terminal, start=1):
            name = str(event.value if isinstance(event, EngineEventType) else event)
            data = dict(kwargs)
            record = EngineEvent(
                seq=events._seq_counter + offset, ts=ended_at, run_id=effective_run_id,
                event=name, round_index=data.pop("round_index", 0),
                data=events._public_event_data(name, data),
            )
            batch["events"].append(sanitize_output(to_jsonable(record)))

    pending = iter(terminal)

    def deliver(_record):
        event, kwargs = next(pending)
        events.emit(event, **kwargs)

    settlement_store.resume_finalization(effective_run_id, emit=deliver)
    events.settled.set()
    notify_state(final=True)
    return result


def finalize_synthesis(
    *,
    planner: IntentPlanner,
    monotonic: Clock,
    call_bounded: Callable[..., tuple[str, Any, float]],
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
    # Lineage mode: seal first (section 5.6), then the finalize input; {} in legacy mode. A
    # string is the lineage fault: the finalizer is neither invoked nor charged.
    lineage_kwargs = lineage() if lineage is not None else {}
    constraints = objective_spec.constraints
    rem_steps = constraints.max_total_steps - acc.steps_used - acc.reserved_steps
    finalize = getattr(planner, "finalize", None)
    status = SynthesisStatus.UNAVAILABLE
    text = ""
    detail = ""
    if isinstance(lineage_kwargs, str):
        detail = lineage_kwargs
    elif not callable(finalize):
        detail = "planner does not support finalize"
    elif constraints.max_total_steps == 1:
        detail = "one-step budget allows only a planner decision"
    elif rem_steps < 1:
        detail = "no step budget remaining"
    else:
        bound = deadline if deadline is not None else Deadline(None, clock=monotonic)
        state_now = acc.build_state()

        def assess() -> tuple[str, ObjectiveOutcome | None]:
            result = finalize(
                objective_spec,
                state_now,
                remaining_steps=rem_steps - 1,
                event_sink=sink,
                run_id=run_id,
                **lineage_kwargs,
            )
            # Older custom finalizers may supply only text.
            summary = result if isinstance(result, str) else getattr(result, "text", None)
            assessment = (
                result.objective_outcome if isinstance(result, PlannerFinalization) else None
            )
            return summary.strip() if isinstance(summary, str) else "", assessment

        acc.record_planner_cost(1, 0)
        outcome, payload, _ = call_bounded(assess, bound, token)
        status = SynthesisStatus.FAILED
        if isinstance(sink, _PlannerEventAdapter):
            # Steps beyond the one charged above: a length-truncation retry.
            acc.record_planner_cost(sink.close()[0], 0)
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
