"""Validate a complete independent-task plan before any execution."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from jsonschema import Draft202012Validator

from base_harness.bola_coverage import (
    approved_discovery_get_source_ready,
    bola_case_mutates,
    candidate_attempts,
    get_read_investigated,
    observed_get_source_ready,
)
from base_harness.config import LoopLimits
from base_harness.context_compaction import (
    PayloadCompactionResult,
    compact_planner_payload,
    estimate_client_input_tokens,
    estimate_message_content_tokens,
    estimate_tokens,
    input_token_budget,
)
from base_harness.coverage import planner_ledger
from base_harness.deadline import DeadlineExceeded
from base_harness.discovery_release import planner_needles, planner_release_stamp
from base_harness.errors import (
    ModelError,
    PlannerError,
    PlannerRefusalError,
    PlannerRoundBudgetExhausted,
    XssWorkflowPlanError,
)
from base_harness.intent_context import (
    POLICY_1_ID,
    LineageFault,
    LineageHandoff,
    LineageRoundInput,
    SnapshotFault,
    verify_round_input,
)
from base_harness.prompts import load_prompt
from base_harness.protocols import (
    BolaRouteSet,
    EventSink,
    ModelClient,
    OutputGuard,
    PayloadBuilder,
    ToolCatalog,
    ToolExecutor,
    await_salvaged_decision,
    complete_phase,
    decision_outcome,
    observe_model_sends,
)
from base_harness.scan_selection import decode_scan_profiles, is_category_scan_tool
from base_harness.types import (
    COMPACTION_CONTEXT_MODES,
    LEDGER_PROJECTION_DEFAULT,
    EventType,
    ExplorationState,
    FinishReason,
    IntentTask,
    Message,
    ObjectiveOutcome,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    PlannerFinalization,
    ToolStatus,
)
from base_harness.worker_profiles import (
    CapabilitySnapshot,
    disallowed_tools_message,
    load_default_snapshot,
    planner_profile_field,
    profile_disallowed_tools,
)
from base_harness.xss_workflow import xss_workflow_issue

from .bola_queue import (
    distinct_bola_candidates,
    functional_route,
    rejected_same_source_ids,
)
from .frontier import (
    FrontierCoverageGate,
    budget_left,
    build_frontier,
    gate_verdict,
    reprompt_text,
    stagnant_rounds,
)
from .iterative import (
    IntentSalvage,
    PlannerContextRecovery,
    build_decision_messages,
    build_finalize_messages,
    compute_budgets,
    decision_to_json,
    in_round_retry_deadline_error,
    in_round_retry_delay,
    is_model_refusal,
    lineage_mode,
    lineage_own_ids_all_excluded,
    load_decision_data,
    parse_strict_json,
    run_finalize_call,
    run_planner_conversation,
    salvage_continue_intents,
    salvage_round_intent_ids,
    sleep_in_round_retry,
    validate_decision_payload,
    wait_before_in_round_retry,
)
from .pi_compaction import EVENT_KIND as PI_COMPACTION_EVENT_KIND
from .pi_compaction import (
    PiCompactionError,
    PiCompactionSettings,
    PiRound,
    PlannerPiTranscripts,
    Withholding,
)
from .projection import LedgerProjector, SlidingWindowProjector

if TYPE_CHECKING:  # core_compat_wiring imports core_compat, which imports this package.
    from base_harness.core_compat_wiring import CoreCompatState
from .restricted import RestrictedCatalog
from .round_session import PlannerRoundSession, RoundTurn, planner_delta_rounds

# One decision and at most three corrective retries per round, each after an in-round backoff
# (iterative.in_round_retry_delay).
_MAX_DECISION_ATTEMPTS = 4
# Intent-lineage circuit breaker (design P0-11): this many consecutive rejected attempts of one
# round in which the decision named at least one intent and every own ID was id_excluded end
# the round with a host exclusion fault instead of spending the remaining attempts.
_EXCLUDED_ID_BREAKER_ATTEMPTS = 2


_UNPARSEABLE = object()


class _CostTally:
    """Forwards planner events and cost to the round sink (if any) while counting the cost.

    A failed planner attempt returns no cost; the tally lets a salvaged decision report
    the steps and tool calls that attempt consumed, with or without a sink.
    """

    def __init__(self, sink: EventSink | None) -> None:
        self._sink = sink
        self.steps = 0
        self.tool_calls = 0
        # Usage of the latest response (pi_compaction keeps the accepted decision's usage).
        self.last_usage: Any = None

    def emit(self, event: EventType, **data: Any) -> None:
        if self._sink is not None:
            self._sink.emit(event, **data)

    def _record_planner_cost(self, *, steps: int = 0, tool_calls: int = 0) -> None:
        self.steps += steps
        self.tool_calls += tool_calls
        record = getattr(self._sink, "_record_planner_cost", None)
        if record is not None:
            record(steps=steps, tool_calls=tool_calls)

    def _record_planner_usage(self, usage: Any) -> None:
        self.last_usage = usage
        record = getattr(self._sink, "_record_planner_usage", None)
        if record is not None:
            record(usage)
_DISCOVERY_BUDGETS = {
    "list": (8, 8), "detail": (5, 4), "transactions": (8, 8),
    "inquiry_list": (8, 8), "inquiry_family": (8, 8),
}
# Discovery stage -> the complete tool tuple stamped onto its intent. A trusted planner
# assignment: injected route data cannot select a stage's tools.
_DISCOVERY_STAGE_TOOLS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "list": ("http_request", "auth_context_handoff", "bola_seed_account_list"),
    "detail": ("http_request", "auth_context_handoff", "bola_seed_account_detail"),
    "transactions": ("http_request", "auth_context_handoff", "bola_seed_account_transactions"),
    "inquiry_list": ("http_request", "auth_context_handoff", "bola_seed_inquiry_list"),
    "inquiry_family": ("http_request", "auth_context_handoff", "bola_pin_inquiry_family"),
})


# Retry hint for reused intent IDs. Lineage mode removes `executed_intent_ids` from the payload,
# so its variant names the ledger instead (RFC v6 section 6.6).
_RETRY_NEW_IDS = {
    False: "Use new intent IDs that do not appear in prior_decisions or executed_intent_ids.",
    True: "Use new intent IDs that do not appear in prior_decisions or intent_ledger.",
}


def _recorded_decision(
    decision: PlannerDecision, round_index: int
) -> tuple[int, str, str, tuple[str, ...]]:
    """What a decision returned to the engine and the engine's record of it must share.

    The engine records the effective decision: it may drop or change intents (budget fit,
    lineage admission, no time left) or not record the round at all. The cross-round
    conversation keeps the model's own decision text, so it is extended only when this is
    equal for both (`round_session.RoundTurn.start`). `round_index` is the round the decision
    belongs to: the engine stamps it on the record, so an older round's record with the same
    action, summary and intent IDs never stands in for the previous round's.
    """
    return (
        round_index, str(getattr(decision.action, "value", decision.action)), decision.summary,
        tuple(item.id for item in decision.intents),
    )


def pi_withholding(state: ExplorationState) -> Withholding:
    """What a pi_compaction request built from `state` must not show (rule D, Iter43)."""
    return Withholding.from_state(state)


def _decision_shape_of(decision: PlannerDecision) -> tuple[str | None, tuple[str, ...]]:
    """`(action, intent IDs)` of a returned decision (pi_compaction fallback shape)."""
    return (
        str(getattr(decision.action, "value", decision.action)),
        tuple(item.id for item in decision.intents),
    )


def lineage_unavailable(fault: SnapshotFault) -> PlannerError:
    """The public form of a whole-round lineage fault (RFC v6 section 4.1)."""
    return PlannerError(f"intent lineage context unavailable: {fault.value}")


def _emit_repairs(
    event_sink: EventSink | None, attempt: int, repairs: list[str], *, payload_valid: bool
) -> None:
    """Record Stage-1 local repairs applied to one planner decision response."""
    if repairs and event_sink is not None:
        event_sink.emit(
            EventType.GUARD,
            kind="planner_decision_repaired",
            scope="planner",
            attempt=attempt,
            repairs=list(repairs),
            payload_valid=payload_valid,
        )


def _missing_selected_scan_profiles(
    spec: ObjectiveSpec, state: ExplorationState
) -> tuple[str, ...]:
    raw = spec.metadata.get("scan_profiles")
    if raw is None:
        return ()
    selected = decode_scan_profiles(raw)
    by_id = {summary.intent_id: summary for summary in state.summaries}
    assessed = {
        intent.profile_id
        for prior in state.decisions
        for intent in prior.intents
        if (summary := by_id.get(intent.id)) is not None
        and any(
            activity.status is ToolStatus.OK
            and is_category_scan_tool(intent.profile_id, activity.tool_name)
            for activity in summary.tool_activities
        )
    }
    return tuple(profile for profile in selected if profile not in assessed)


def _unfinished_selected_get(
    state: ExplorationState, budgets: tuple[int, int, int, int],
    discovery_registry: Any | None = None,
    ledger: Any | None = None,
):
    """Find one selected read lead eligible for a single case-specific continuation.

    With the coverage `ledger` of a declared run, only a closed route unit ends a lead: a sent
    object GET or a verifier record that is not a valid attempt leaves it eligible, bounded
    by two completed case rounds per candidate."""
    intents, steps, calls, round_intents = budgets
    if min(intents, round_intents) < 1 or steps < 8 or calls < 8:
        return None
    attempted: Any = (
        candidate_attempts(state) if ledger is None else ledger.closed_candidate_ids()
    )
    summaries = {summary.intent_id: summary for summary in state.summaries}
    for candidate in state.bola_candidates:
        if (not (observed_get_source_ready(candidate)
                 or approved_discovery_get_source_ready(candidate, discovery_registry))
                or candidate.candidate_id in attempted
                or (ledger is None and get_read_investigated(candidate, state))):
            continue
        selected = [
            summaries[intent.id]
            for decision in state.decisions for intent in decision.intents
            if intent.bola_candidate_id == candidate.candidate_id and intent.id in summaries
        ]
        if not selected:
            continue
        if ledger is not None:
            case_rounds = sum(
                intent.bola_candidate_id == candidate.candidate_id
                and "bola_verify_case" in intent.tools and intent.id in summaries
                for decision in state.decisions for intent in decision.intents
            )
            if case_rounds >= 2:
                continue
        elif any(summary.bola_read_verifications for summary in selected):
            continue  # a verifier already ran; its result, including REVIEW, is the evidence
        if any(
            activity.tool_name in {"http_request", "http_send"}
            for summary in selected for activity in summary.tool_activities
        ):
            return candidate
    return None


def _account_read_candidate(
    candidate: Any, discovery_registry: Any | None = None,
    routes: BolaRouteSet | None = None,
) -> bool:
    """Require an ordinary observed GET or a privately pinned discovery GET.

    Only the injected target routes name the account object route; without them no
    candidate is an account read candidate."""
    return bool(
        routes is not None
        and (observed_get_source_ready(candidate)
             or approved_discovery_get_source_ready(candidate, discovery_registry))
        and routes.account_object_route.fullmatch(urlsplit(candidate.url).path) is not None
    )


def _selected_get_issue(
    decision: PlannerDecision, candidate, observed_urls: set[str],
    receipt_urls: tuple[str, str] | None = None,
    *, require_first: bool = True,
) -> str:
    """Require a real read-case assignment or a route-specific REVIEW blocker."""
    if decision.action is not PlannerAction.CONTINUE:
        summary = decision.summary.lower()
        named = candidate.candidate_id in decision.summary or candidate.url in decision.summary
        blocked = any(
            word in summary for word in ("missing", "unavailable", "blocked", "no observed")
        )
        if named and "review" in summary and blocked:
            return ""
        return "terminal lacks a specific REVIEW blocker"
    matching = [intent for intent in decision.intents
                if intent.bola_candidate_id == candidate.candidate_id]
    if len(matching) != 1:
        return "continue must select the exact pending GET candidate once"
    intent = matching[0]
    if require_first and decision.intents[0].id != intent.id:
        return "selected GET intent must be first so aggregate budget fitting cannot drop it"
    if intent.profile_id != "bola_idor":
        return "selected GET intent needs a bola_idor profile worker"
    if intent.max_steps < 8 or intent.max_tool_calls < 8:
        return (
            "selected GET intent needs enough steps and calls for two contexts, "
            "normal lists, three GETs, and verifier"
        )
    selected_indexes = [index for index in range(len(decision.permission_requests))
                        if intent.id in decision.permission_intents.get(index, ())]
    if receipt_urls is not None and len(selected_indexes) != 2:
        return "selected GET case needs only its two derived exact URL grants"
    candidate_url = urlsplit(candidate.url)
    concrete_pattern = re.escape(candidate_url.path).replace(r"\{object\}", r"[^/]+")
    concrete_permissions: dict[str, int] = {}
    for index, request in enumerate(decision.permission_requests):
        if (request["tool"] != "http_request"
                or intent.id not in decision.permission_intents.get(index, ())):
            continue
        permission_url = urlsplit(request["url"])
        same_origin = (permission_url.scheme == candidate_url.scheme
                       and permission_url.netloc == candidate_url.netloc)
        candidate_path = re.fullmatch(concrete_pattern, permission_url.path) is not None
        observed_path = any(
            urlsplit(url).scheme == permission_url.scheme
            and urlsplit(url).netloc == permission_url.netloc
            and urlsplit(url).path == permission_url.path
            for url in observed_urls
        ) and "*" not in permission_url.path
        if receipt_urls is not None:
            observed_path = request["url"] in receipt_urls
        if request["method"] != "GET" or not same_origin or not (
            observed_path
        ):
            return "selected GET intent has an unobserved or overbroad HTTP permission"
        if candidate_path and observed_path:
            concrete_permissions[request["url"]] = request["max_calls"]
    concrete_pair = (
        concrete_permissions == {receipt_urls[0]: 2, receipt_urls[1]: 1}
        if receipt_urls is not None else
        len(concrete_permissions) >= 2
        and sum(count >= 2 for count in concrete_permissions.values()) >= 1
    )
    if not concrete_pair:
        return (
            "selected GET intent needs two distinct exact previously captured object "
            "GET grants (owner twice, requester once); list prose and wildcard "
            "grants cannot authorize object IDs"
        )
    return ""


def _required(routes: BolaRouteSet | None) -> BolaRouteSet:
    """Target routes on a path that only exists when they were injected."""
    if routes is None:
        raise PlannerError("BOLA target routes are not configured")
    return routes


_LIST_COLLECTION_TOOLS = ("http_request", "auth_context_handoff", "bola_pin_account_list")
_LIST_COLLECTION_BUDGET = (8, 8)
_READ_CASE_TOOLS = ("http_request", "auth_context_handoff", "bola_verify_case")


def _list_collection_brief(candidate: Any, routes: BolaRouteSet) -> str:
    """Pre-decision facts that _list_collection_issue checks for a first collection."""
    origin = urlsplit(candidate.url)
    grants = routes.account_list_grants(f"{origin.scheme}://{origin.netloc}")
    min_steps, min_calls = _LIST_COLLECTION_BUDGET
    return (
        "Assign one bola_idor intent bound to this candidate as the first intent, "
        f"with max_steps >= {min_steps} and max_tool_calls >= {min_calls}; the harness "
        "supplies the collection tools. Request only exact GET grants "
        + " and ".join(f"{url} ({count})" for url, count in grants.items())
        + ". In this worker acquire both account contexts, capture identity and "
        "account list for each, then pin each with bola_pin_account_list. Do not "
        "request an object or cross GET in this collection round."
    )


def _list_collection_issue(
    decision: PlannerDecision, candidate, routes: BolaRouteSet,
) -> str:
    """The first selected worker may collect only exact identity and list GETs."""
    matching = [intent for intent in decision.intents
                if intent.bola_candidate_id == candidate.candidate_id]
    if len(matching) != 1 or decision.action is not PlannerAction.CONTINUE:
        return "selected GET needs one account-list collection intent"
    intent = matching[0]
    min_steps, min_calls = _LIST_COLLECTION_BUDGET
    if (decision.intents[0].id != intent.id or intent.profile_id != "bola_idor"
        or intent.max_steps < min_steps or intent.max_tool_calls < min_calls):
        return "selected GET list collection needs a bounded bola_idor worker"
    origin = urlsplit(candidate.url)
    root = f"{origin.scheme}://{origin.netloc}"
    expected = routes.account_list_grants(root)
    selected_requests = [
        request for index, request in enumerate(decision.permission_requests)
        if intent.id in decision.permission_intents.get(index, ())
    ]
    if len(selected_requests) != 2:
        return "selected GET list collection needs exactly two narrow GET grants"
    grants = {}
    for request in selected_requests:
        if request["tool"] != "http_request" or request["method"] != "GET":
            return "selected GET list collection has non-read permission"
        grants[request["url"]] = request["max_calls"]
    if grants != expected:
        return (f"selected GET list collection needs exact {routes.account_list_path} "
                f"and {routes.identity_path} GET grants")
    return ""


def _discovery_issue(
    decision: PlannerDecision, candidate: Any, phase: str,
    exact_urls: dict[str, int],
) -> str:
    """Constrain JS-grounded bootstrap to one explicitly approved read stage."""
    if decision.action is not PlannerAction.CONTINUE:
        named = candidate.candidate_id in decision.summary
        blocked = any(term in decision.summary.lower() for term in (
            "missing", "unavailable", "blocked", "denied", "expired",
        ))
        return (
            "" if named and "REVIEW" in decision.summary and blocked
            else "discovery needs a bounded intent or a specific REVIEW blocker"
        )
    matching = [intent for intent in decision.intents
                if intent.bola_candidate_id == candidate.candidate_id]
    if len(matching) != 1 or decision.intents[0].id != matching[0].id:
        return "discovery must select the exact JS lead once as the first intent"
    intent = matching[0]
    min_steps, min_calls = _DISCOVERY_BUDGETS[phase]
    if (intent.profile_id != "bola_idor"
            or intent.max_steps < min_steps
            or intent.max_tool_calls < min_calls):
        return (f"{phase} discovery needs a bola_idor worker with "
                f"max_steps >= {min_steps} and max_tool_calls >= {min_calls}")
    selected = [request for index, request in enumerate(decision.permission_requests)
                if intent.id in decision.permission_intents.get(index, ())]
    if len(selected) != len(exact_urls) or len(decision.permission_requests) != len(exact_urls):
        return "discovery needs only its exact stage GET grants"
    actual: dict[str, int] = {}
    for request in selected:
        if request["tool"] != "http_request" or request["method"] != "GET":
            return "discovery cannot request a mutation"
        url = request["url"]
        if url in actual or "*" in url or urlsplit(url).query or urlsplit(url).fragment:
            return "discovery needs unique queryless exact URLs"
        actual[url] = request["max_calls"]
    if actual != exact_urls:
        return "discovery approval does not match the attested stage URLs and limits"
    return ""


def _bind_get_case(decision: PlannerDecision, candidate) -> PlannerDecision:
    """Carry the required evidence sequence into the selected worker's task."""
    appendix = (
        f"\nSelected GET BOLA route: {candidate.url}. Acquire verified owner and requester "
        "auth contexts. Use only object IDs observed in normal account lists or other "
        "trustworthy captures; never infer IDs from this route template. In this worker "
        "capture owner GET of the owner's object, requester GET of the requester's own "
        "object, and requester cross GET of the owner's object, in that order. Call "
        "bola_verify_case with those same-worker transaction IDs. If any prerequisite "
        "is missing or verification cannot run, report REVIEW with the specific missing "
        "evidence. Do not claim PASS or FAIL without verifier evidence."
    )
    return replace(decision, intents=tuple(
        replace(intent, instructions=intent.instructions + appendix)
        if intent.bola_candidate_id == candidate.candidate_id else intent
        for intent in decision.intents
    ))


@dataclass(frozen=True, slots=True)
class PlannerLimits:
    max_tasks: int = 4
    max_total_steps: int = 24
    max_total_tool_calls: int = 60
    max_plan_chars: int = 32_000

    def __post_init__(self) -> None:
        for key, value in asdict(self).items():
            if type(value) is not int or value < 1:
                raise ValueError(f"{key} must be a positive integer")


@dataclass(frozen=True, slots=True)
class PlannedTask:
    id: str
    task: str
    instructions: str
    tools: tuple[str, ...]
    max_steps: int
    max_tool_calls: int
    profile_id: str = "general"


@dataclass(frozen=True, slots=True)
class Plan:
    objective: str
    tasks: tuple[PlannedTask, ...]
    capability_digest: str | None = None


def _ledger_threshold_bytes(spec: ObjectiveSpec, input_budget: int | None) -> int | None:
    """`core_compat_wiring.ledger_threshold_bytes`, imported on first use (import cycle)."""
    if spec.ledger_projection == LEDGER_PROJECTION_DEFAULT:
        return None
    from base_harness.core_compat_wiring import ledger_threshold_bytes

    return ledger_threshold_bytes(spec, input_budget)


class Planner:
    """One model request, no tools executed, strict JSON output with no repair retries."""

    def __init__(
        self,
        model: ModelClient,
        catalog: ToolCatalog,
        *,
        limits: PlannerLimits | None = None,
        loop_limits: LoopLimits | None = None,
        snapshot: CapabilitySnapshot | None = None,
        bola_list_registry: Any | None = None,
        bola_family_registry: Any | None = None,
        bola_discovery_registry: Any | None = None,
        auth_store: Any | None = None,
        bola_routes: BolaRouteSet | None = None,
        operator_family_role_provider: Callable[[str, str], tuple[str, str] | None] | None = None,
        output_guard: OutputGuard | None = None,
        checklist_status: Mapping[str, Any] | None = None,
        frontier_gate: FrontierCoverageGate | None = None,
        payload_builder: PayloadBuilder | None = None,
        lineage_policy_id: str = POLICY_1_ID,
        lineage_prompt_names: Mapping[str, str] | None = None,
        lineage_card_overrides: Mapping[str, Mapping[str, Any]] | None = None,
        cross_round_session: bool = True,
        ledger_projector: LedgerProjector | None = None,
        core_compat_state: CoreCompatState | None = None,
    ) -> None:
        self._model = model
        # Planner view of the intent ledger in lineage mode (Iteration 49). The default sliding
        # window is `fold_planner_ledger` byte for byte; StablePrefixProjector is opt-in. The
        # assembly root passes `LineageBundle.projector` (Iteration 51); a Planner built
        # without one follows the spec's `ledger_projection` on its first decision.
        self._ledger_projector: LedgerProjector = (
            ledger_projector if ledger_projector is not None else SlidingWindowProjector()
        )
        self._ledger_projector_injected = ledger_projector is not None
        self._spec_projector_key: tuple[str, str, int | None] | None = None
        # Iteration 51: the caller-owned core_compat holder (question ledger view); read only in
        # a spec.core_compat run.
        self._core_compat_state = core_compat_state
        # Cross-round conversation for a model that resumes sessions or that opted in to being
        # sent it whole (transcript replay, bounded by the client's own round count); inert for
        # every other.
        self._round_session = PlannerRoundSession(
            model, enabled=cross_round_session,
            max_delta_rounds=planner_delta_rounds(model),
        )
        # Iter53: the chronological conversations of context_mode="pi_compaction" runs, per
        # run (`planner.pi_compaction`). Untouched by every other mode.
        self._pi_transcripts = PlannerPiTranscripts()
        # Intent-lineage seams (RFC v6 sections 9.2-9.3), used only when the spec's
        # context_mode is intent_lineage. None resolves slice B's production functions lazily.
        self._payload_builder = payload_builder
        self._lineage_policy_id = lineage_policy_id
        self._lineage_prompt_names = lineage_prompt_names
        self._lineage_card_overrides = lineage_card_overrides
        # Opt-in experiment setting. None (the default) keeps every prompt and decision as before.
        self._frontier_gate = (
            frontier_gate if frontier_gate is not None and frontier_gate.enabled else None
        )
        # Early completions the gate rejected and re-prompted, over the whole run.
        self.frontier_gate_overrides = 0
        # Bounded, fenced inventory of a bound checklist PDF (None for every other run). It is
        # planner input only: it is never copied into an intent or a worker message.
        self._checklist_status = checklist_status
        # Optional prompt-injection detector for planner tool output (same as workers).
        self._output_guard = output_guard
        self.snapshot = snapshot if snapshot is not None else load_default_snapshot()
        self._catalog = catalog
        self._limits = limits if limits is not None else PlannerLimits()
        loop_limits = loop_limits if loop_limits is not None else LoopLimits()
        self._loop_limits = loop_limits
        self._bola_list_registry = bola_list_registry
        self._bola_family_registry = bola_family_registry
        self._bola_discovery_registry = bola_discovery_registry
        self._auth_store = auth_store
        # Target routes come only from the composition root. List collection and JS
        # discovery stages cannot be built without them, so refuse that configuration
        # instead of running those stages against an implicit target.
        if bola_routes is None and (
            bola_list_registry is not None or bola_discovery_registry is not None
        ):
            raise ValueError("BOLA list or discovery registries require bola_routes")
        self._bola_routes = bola_routes
        self._operator_family_role_provider = operator_family_role_provider
        self.pending_read_case: dict[str, Any] | None = None
        self.pending_family_read_case: dict[str, Any] | None = None
        self.pending_discovery_case: dict[str, Any] | None = None
        self.pending_bola_cases: dict[str, dict[str, Any]] = {}
        for name, minimum in (("max_steps", 1), ("max_tool_calls", 0)):
            value = getattr(loop_limits, name)
            if type(value) is not int or value < minimum:
                raise ValueError(f"loop {name} must be an integer >= {minimum}")

    def _account_read(self, candidate: Any) -> bool:
        return _account_read_candidate(
            candidate, self._bola_discovery_registry, self._bola_routes,
        )

    def _present(self, names: tuple[str, ...]) -> tuple[str, ...]:
        """Stamp only tool names registered in this run's catalog."""
        return tuple(name for name in names if self._catalog.get(name) is not None)

    def _stamp_tools(
        self, decision: PlannerDecision, candidate_id: str, names: tuple[str, ...],
    ) -> PlannerDecision:
        """Harness-owned narrowing: the bound BOLA intent gets exactly its stage's tools."""
        tools = self._present(names)
        return replace(decision, intents=tuple(
            replace(intent, tools=tools) if intent.bola_candidate_id == candidate_id
            else intent for intent in decision.intents
        ))

    @property
    def loop_limits(self) -> LoopLimits:
        """The per-intent schema maxima of this planner's decisions (the engine caps a budget
        retry's hint floor at them, `retry_requests.budget_floor`)."""
        return self._loop_limits

    @property
    def catalog(self) -> ToolCatalog:
        """The run's worker tool registry (engine resolves an intent's effective tools)."""
        return self._catalog

    def _ready_family_case(self, run_id: str, candidate: Any) -> dict[str, Any] | None:
        """Read only reviewed source, explicit roles and a fresh A/B receipt pair."""
        registry = self._bola_family_registry
        provider = self._operator_family_role_provider
        if (registry is None or provider is None
                or not (observed_get_source_ready(candidate)
                        or approved_discovery_get_source_ready(
                            candidate, self._bola_discovery_registry,
                        ))):
            return None
        try:
            roles = provider(run_id, candidate.candidate_id)
            if (not isinstance(roles, tuple) or len(roles) != 2
                    or not all(isinstance(item, str) and item for item in roles)
                    or roles[0] == roles[1]):
                return None
            source = registry.source_for_candidate(run_id, candidate.candidate_id)
            pair = registry.ready_pair(run_id, candidate.candidate_id, roles[0], roles[1])
        except (KeyError, TypeError, ValueError):
            return None
        if (source is None or source.review is None or pair is None
                or source.family == "accounts"
                or source.route_template != candidate.url
                or source.review.detail_transaction_id != candidate.source_transaction_id
                or source.review.worker_run_id != candidate.source_worker_run_id
                or source.review.object_id != candidate.original_id
                or pair.route_template != candidate.url
                or pair.family != source.family
                or pair.reviewed_read_ref != source.reviewed_read_ref
                or pair.owner_url == pair.requester_url):
            return None
        return {
            "run_id": run_id,
            "candidate_id": candidate.candidate_id,
            "template": candidate.url,
            "owner_receipt_id": pair.owner_receipt_id,
            "requester_receipt_id": pair.requester_receipt_id,
            "owner_url": pair.owner_url,
            "requester_url": pair.requester_url,
            "owner_account_id": roles[0],
            "requester_account_id": roles[1],
            "family": pair.family,
            "reviewed_read_ref": pair.reviewed_read_ref,
        }

    def _append_ready_family_reads(
        self, decision: PlannerDecision, state: ExplorationState,
        budgets: tuple[int, int, int, int],
        *, exclude_candidate_ids: frozenset[str] = frozenset(),
        ledger: Any | None = None,
    ) -> PlannerDecision:
        """Add independent reviewed GET cases with isolated exact approvals."""
        if "bola_idor" not in self.snapshot.profiles:
            return decision
        if decision.action is PlannerAction.ABORT:
            return decision
        by_id = {candidate.candidate_id: candidate for candidate in state.bola_candidates}
        if any(
            bola_case_mutates(
                item.id, item.tools, by_id[item.bola_candidate_id],
                decision.permission_requests, decision.permission_intents,
            )
            for item in decision.intents if item.bola_candidate_id in by_id
        ):
            return decision
        spare = min(3, budgets[0], budgets[3]) - len(decision.intents)
        steps_left = budgets[1] - sum(intent.max_steps for intent in decision.intents)
        calls_left = budgets[2] - sum(intent.max_tool_calls for intent in decision.intents)
        if spare < 1 or steps_left < 8 or calls_left < 8:
            return decision
        candidates = {candidate.candidate_id: candidate for candidate in state.bola_candidates}
        selected_routes = {
            functional_route(candidates[intent.bola_candidate_id])
            for intent in decision.intents if intent.bola_candidate_id in candidates
        }
        grants = {(request["method"], request["url"])
                  for request in decision.permission_requests}
        prior_ids = {intent.id for prior in state.decisions for intent in prior.intents}
        prior_ids.update(summary.intent_id for summary in state.summaries)
        intents = list(decision.intents)
        requests = list(decision.permission_requests)
        mapping = dict(decision.permission_intents)
        rejected_ids = rejected_same_source_ids(state) | exclude_candidate_ids
        for candidate in distinct_bola_candidates(
            state, limit=len(state.bola_candidates), ledger=ledger,
        ):
            if spare < 1 or steps_left < 8 or calls_left < 8:
                break
            if candidate.candidate_id in rejected_ids:
                continue
            route = functional_route(candidate)
            if (route in selected_routes
                    or not (observed_get_source_ready(candidate)
                            or approved_discovery_get_source_ready(
                                candidate, self._bola_discovery_registry,
                            ))):
                continue
            if self._account_read(candidate):
                continue
            case = self._ready_family_case(state.run_id, candidate)
            if case is None:
                continue
            owner_url, requester_url = case["owner_url"], case["requester_url"]
            if ("GET", owner_url) in grants or ("GET", requester_url) in grants:
                continue
            identifier = f"bola_read_{candidate.candidate_id[5:]}"
            if identifier in prior_ids or any(item.id == identifier for item in intents):
                continue
            source_note = (
                f"Reviewed normal GET source candidate={candidate.candidate_id}, "
                f"source_transaction={candidate.source_transaction_id}, "
                f"source_request_sha256={candidate.source_request_sha256}, "
                f"review_ref={case['reviewed_read_ref']}; original receipts "
                f"owner={case['owner_receipt_id']}, "
                f"requester={case['requester_receipt_id']}. "
                f"Exact owner URL {owner_url}; exact requester URL {requester_url}. "
                "Acquire both verified contexts. In this worker capture owner baseline, "
                "requester own baseline, then cross GET without other HTTP between. "
                f"Call bola_verify_case with case_id={candidate.candidate_id}, the "
                "original receipts and same-worker transaction IDs. If a baseline "
                "fails, do not cross; record REVIEW."
            )
            intents.append(IntentTask(
                id=identifier, profile_id="bola_idor", bola_candidate_id=candidate.candidate_id,
                intent=f"Verify GET {candidate.url}",
                task="Compare one independently reviewed object read route",
                instructions=source_note,
                tools=self._present(_READ_CASE_TOOLS),
                max_steps=8, max_tool_calls=8,
            ))
            for url, count in ((owner_url, 2), (requester_url, 1)):
                mapping[len(requests)] = (identifier,)
                requests.append({"tool": "http_request", "method": "GET",
                                 "url": url, "max_calls": count})
                grants.add(("GET", url))
            self.pending_bola_cases[identifier] = {
                **case, "intent_id": identifier, "kind": "family_read",
            }
            selected_routes.add(route)
            spare -= 1
            steps_left -= 8
            calls_left -= 8
        if len(intents) == len(decision.intents):
            return decision
        return replace(
            decision, action=PlannerAction.CONTINUE, intents=tuple(intents),
            permission_requests=tuple(requests), permission_intents=mapping,
            proposed_outcome=None,
            summary=decision.summary + "; continued independent reviewed GET route(s)",
        )

    def _schema(self) -> dict:
        text = {"type": "string", "minLength": 1, "pattern": r"\S"}
        return {
            "type": "object",
            "additionalProperties": False,
            "required": ["tasks"],
            "properties": {
                "tasks": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": self._limits.max_tasks,
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "id",
                            "task",
                            "instructions",
                            "tools",
                            "max_steps",
                            "max_tool_calls",
                        ],
                        "properties": {
                            "profile_id": planner_profile_field(self.snapshot),
                            "id": {"type": "string", "pattern": r"^[A-Za-z0-9_-]{1,64}$"},
                            "task": text,
                            "instructions": text,
                            "tools": {
                                "type": "array",
                                "uniqueItems": True,
                                "items": {"enum": self._catalog.names()}
                                if self._catalog.names()
                                else False,
                            },
                            "max_steps": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": self._loop_limits.max_steps,
                            },
                            "max_tool_calls": {
                                "type": "integer",
                                "minimum": 0,
                                "maximum": self._loop_limits.max_tool_calls,
                            },
                        },
                    },
                }
            },
        }

    def plan(self, objective: str) -> Plan:
        if not isinstance(objective, str) or not objective.strip():
            raise PlannerError("objective must not be blank")
        prompt = load_prompt(
            "planner/plan_system.md",
            sqli_guidance=load_prompt("planner/sqli_guidance.md"),
            schema=json.dumps(self._schema()),
            limits=json.dumps(asdict(self._limits)),
            tool_schemas=json.dumps(self._catalog.schemas()),
        )
        try:
            response = complete_phase(
                self._model,
                "planner_plan",
                [Message("system", prompt), Message("user", objective)],
                [],
            )
        except DeadlineExceeded:
            raise
        except ModelError as exc:
            raise PlannerError(f"planning model failed: {exc}") from exc
        if response.finish_reason is not FinishReason.STOP:
            decision_outcome(self._model, "not_checked", "rejected")
            raise PlannerError(f"plan did not finish normally: {response.finish_reason}")
        if response.message.role != "assistant" or response.message.tool_calls:
            decision_outcome(self._model, "not_checked", "rejected")
            raise PlannerError("plan must be assistant JSON without tool calls")
        try:
            plan = self.parse(objective, response.message.content)
        except PlannerError:
            decision_outcome(self._model, "invalid", "rejected")
            raise
        decision_outcome(self._model, "valid", "accepted")
        return plan

    def parse(self, objective: str, content: str) -> Plan:
        """Parse and validate saved/model JSON with the same pre-execution checks."""
        if not isinstance(objective, str) or not objective.strip():
            raise PlannerError("objective must not be blank")
        data = parse_strict_json(content, self._limits.max_plan_chars, PlannerError)
        error = next(Draft202012Validator(self._schema()).iter_errors(data), None)
        if error is not None:
            path = ".".join(map(str, error.absolute_path)) or "$"
            raise PlannerError(f"invalid plan at {path}: {error.message[:300]}")
        tasks = tuple(PlannedTask(**{**t, "tools": tuple(t["tools"])}) for t in data["tasks"])
        if len({t.id for t in tasks}) != len(tasks):
            raise PlannerError("duplicate task IDs")
        for task in tasks:
            if task.profile_id not in self.snapshot.profiles:
                raise PlannerError("unknown worker profile")
            profile = self.snapshot.profiles[task.profile_id]
            if task.tools and profile.allowed_tools == ():
                raise PlannerError("profile requires tools=[]")
            if disallowed := profile_disallowed_tools(
                self.snapshot.profiles[task.profile_id], task.tools
            ):
                raise PlannerError(disallowed_tools_message(
                    f"task {task.id}", self.snapshot.profiles[task.profile_id], disallowed
                ))
            if any(type(v) is not int for v in (task.max_steps, task.max_tool_calls)):
                raise PlannerError("task budgets must be integers")
            if any(self._catalog.get(name) is None for name in task.tools):
                raise PlannerError(f"unknown tool in task {task.id}")
            rejected = set(task.tools) - set(profile.tools_for(task.tools))
            if rejected:
                raise PlannerError(
                    f"tools not allowed by profile {task.profile_id} in task {task.id}: "
                    + ", ".join(sorted(rejected))
                )
            if any(name.startswith("xss_verify_") for name in task.tools) \
                    and task.profile_id != "xss_proof":
                raise PlannerError(f"XSS proof task {task.id} requires profile xss_proof")
        if sum(t.max_steps for t in tasks) > self._limits.max_total_steps:
            raise PlannerError("plan exceeds total step budget")
        if sum(t.max_tool_calls for t in tasks) > self._limits.max_total_tool_calls:
            raise PlannerError("plan exceeds total tool-call budget")
        return Plan(objective, tasks, self.snapshot.digest)

    def validate(self, plan: Plan) -> Plan:
        """Revalidate even caller-constructed plans before execution."""
        if plan.capability_digest is not None and plan.capability_digest != self.snapshot.digest:
            raise PlannerError("capability snapshot changed since planning")
        return self.parse(plan.objective, json.dumps({"tasks": [asdict(t) for t in plan.tasks]}))

    def _lineage_pair(
        self,
        spec: ObjectiveSpec,
        state: ExplorationState,
        round_index: int,
        intent_context: LineageRoundInput | None,
        lineage_handoff: LineageHandoff | None,
    ) -> tuple[LineageRoundInput | None, LineageHandoff | None]:
        """Verify the pair at a public entry (RFC v6 section 4.1).

        Legacy mode ignores a supplied pair and returns (None, None). Lineage mode raises
        `PlannerError("intent lineage context unavailable: <fault>")` on the first fault,
        before anything is built, with `executed` taken from `state.summaries`.
        """
        if not lineage_mode(spec.constraints.context_mode):
            return None, None
        fault = verify_round_input(
            intent_context, lineage_handoff, expected_run_id=state.run_id,
            round_index=round_index, expected_policy_id=self._lineage_policy_id,
            executed=[(summary.intent_id, summary.worker_run_id) for summary in state.summaries],
        )
        if fault is not None:
            raise lineage_unavailable(fault)
        return intent_context, lineage_handoff

    @property
    def pi_transcripts(self) -> PlannerPiTranscripts:
        """The pi_compaction conversations of this planner (Iter53)."""
        return self._pi_transcripts

    def pi_transcript_reset(self, run_id: str) -> None:
        """Drop any previous run's transcript, including pending decisions."""
        self._pi_transcripts.reset(run_id)

    def pi_transcript_export(self, run_id: str) -> dict[str, Any] | None:
        """The run's pi_compaction conversation for a round checkpoint (None: none kept)."""
        return self._pi_transcripts.export(run_id)

    def pi_transcript_restore(self, run_id: str, data: Mapping[str, Any]) -> None:
        """Restore a checkpointed pi_compaction conversation (ValueError when invalid)."""
        self._pi_transcripts.restore(run_id, data)

    @property
    def ledger_projector(self) -> LedgerProjector:
        """The projector the next lineage decision uses (Iteration 51 wiring checks)."""
        return self._ledger_projector

    def _spec_ledger_projector(self, spec: ObjectiveSpec, run_id: str) -> LedgerProjector:
        """The injected projector, or for a Planner built without one the projector of this
        run's spec, resolved per run: a fresh `StablePrefixProjector` for each stable_prefix
        run (its marker cache never crosses runs) and the default sliding window otherwise, so
        a reused Planner does not carry an earlier run's projector into a default run."""
        if self._ledger_projector_injected:
            return self._ledger_projector
        key = (run_id, spec.ledger_projection, spec.ledger_fold_threshold_bytes)
        if key != self._spec_projector_key:
            if spec.ledger_projection == "stable_prefix":
                # Deferred: core_compat_wiring imports core_compat, which imports this package.
                from base_harness.core_compat_wiring import ledger_projector_for

                self._ledger_projector = ledger_projector_for(spec)
            elif not isinstance(self._ledger_projector, SlidingWindowProjector):
                self._ledger_projector = SlidingWindowProjector()
            self._spec_projector_key = key
        return self._ledger_projector

    def decide(
        self,
        spec: ObjectiveSpec | str,
        state: ExplorationState | None = None,
        *,
        remaining_intents: int | None = None,
        remaining_steps: int | None = None,
        remaining_tool_calls: int | None = None,
        executor: ToolExecutor | None = None,
        event_sink: EventSink | None = None,
        run_id: str = "",
        intent_context: LineageRoundInput | None = None,
        lineage_handoff: LineageHandoff | None = None,
        final_review_sweep: Mapping[str, Any] | None = None,
    ) -> PlannerDecision:
        """Plan one iterative round from objective, state, and remaining budgets.

        In intent-lineage mode the pair `intent_context` / `lineage_handoff` is verified once,
        before any payload is built, and the same two objects are passed by keyword to every
        message build, parse, salvage and singleton validation of the round. A lineage fault at
        any point is a whole-round failure: `PlannerError("intent lineage context unavailable:
        <fault>")`, never retried or salvaged.

        `final_review_sweep` is set by the engine in a round of the pre-Judge final REVIEW
        sweep (ENH-02); the lineage payload then shows it as
        `lineage_unresolved.final_review_sweep`. The engine, not this planner, refuses an
        intent without `retry_of` in such a round.
        """
        turn = self._round_session.open(getattr(state, "run_id", None) or run_id)
        try:
            return self._decide(
                spec, state, remaining_intents=remaining_intents,
                remaining_steps=remaining_steps, remaining_tool_calls=remaining_tool_calls,
                executor=executor, event_sink=event_sink, run_id=run_id,
                intent_context=intent_context, lineage_handoff=lineage_handoff, turn=turn,
                final_review_sweep=final_review_sweep,
            )
        except LineageFault as exc:
            raise lineage_unavailable(exc.fault) from exc
        finally:
            # A round that did not end on an accepted model decision is not extended.
            turn.close()

    def _decide(
        self,
        spec: ObjectiveSpec | str,
        state: ExplorationState | None,
        *,
        remaining_intents: int | None,
        remaining_steps: int | None,
        remaining_tool_calls: int | None,
        executor: ToolExecutor | None,
        event_sink: EventSink | None,
        run_id: str,
        intent_context: LineageRoundInput | None,
        lineage_handoff: LineageHandoff | None,
        turn: RoundTurn,
        final_review_sweep: Mapping[str, Any] | None = None,
    ) -> PlannerDecision:
        normalized_spec, normalized_state = self._normalize_inputs(spec, state, run_id=run_id)
        round_index = normalized_state.round_index + 1
        intent_context, lineage_handoff = self._lineage_pair(
            normalized_spec, normalized_state, round_index, intent_context, lineage_handoff
        )
        lineage = intent_context is not None
        if "bola_idor" not in self.snapshot.profiles:
            normalized_state = replace(normalized_state, bola_candidates=())
        if any(n.startswith("text_") for n in normalized_spec.constraints.planner_tools):
            raise PlannerError("planner_tools cannot select private supplied-text tools")
        budgets = compute_budgets(
            normalized_spec,
            normalized_state,
            remaining_intents,
            remaining_steps,
            remaining_tool_calls,
        )
        input_budget = input_token_budget(getattr(self._model, "model_config", None))
        # Iter53: a pi_compaction round sends the whole payload only as its first message and
        # bounds the conversation by Pi compaction, so the payload is built uncompacted.
        pi_mode = normalized_spec.constraints.context_mode in COMPACTION_CONTEXT_MODES
        payload_budget = None if pi_mode else input_budget
        ledger_projector = self._spec_ledger_projector(
            normalized_spec, normalized_state.run_id,
        )
        fold_threshold = _ledger_threshold_bytes(normalized_spec, input_budget)
        gate = self._frontier_gate
        frontier = frontier_summary = None
        stagnant = 0
        if gate is not None:
            frontier = build_frontier(normalized_state, normalized_spec.scope)
            stagnant = stagnant_rounds(normalized_state, normalized_spec.scope)
            frontier_summary = frontier.summary(gate.top_k, stagnant_rounds=stagnant)
        gate_reprompted = False
        original_payload: dict[str, Any] = {}

        def decision_messages(*, minimal_context: bool = False) -> list[Message]:
            original_payload.clear()
            return build_decision_messages(
                normalized_spec,
                normalized_state,
                self._catalog,
                self._loop_limits,
                round_index,
                budgets,
                snapshot=self.snapshot,
                bola_discovery_registry=self._bola_discovery_registry,
                input_budget=payload_budget,
                payload_out=original_payload,
                checklist_status=self._checklist_status,
                frontier_summary=frontier_summary,
                intent_context=intent_context,
                lineage_handoff=lineage_handoff,
                payload_builder=self._payload_builder,
                expected_policy_id=self._lineage_policy_id,
                prompt_names=self._lineage_prompt_names,
                card_overrides=self._lineage_card_overrides,
                minimal_context=minimal_context,
                final_review_sweep=final_review_sweep,
                ledger_projector=ledger_projector,
                ledger_threshold_bytes=fold_threshold,
                core_compat_state=self._core_compat_state,
            )

        messages = decision_messages()
        system_prompt = messages[0].content
        # This round's host briefs (BOLA cases, discovery stages, blockers): user messages after
        # the state, outside its payload. They reach the model only through `turn.start`, which
        # compares them with the briefs of the round a conversation would extend.
        briefs: list[Message] = []

        def reproject_initial_user() -> PayloadCompactionResult:
            tool_names = normalized_spec.constraints.planner_tools
            schemas = RestrictedCatalog(self._catalog, tool_names).schemas() if tool_names else []
            return compact_planner_payload(
                original_payload,
                target_tokens=input_budget,
                system_tokens=estimate_message_content_tokens("system", system_prompt),
                tool_tokens=estimate_tokens(json.dumps(schemas, ensure_ascii=False)),
                aggressive=True,
                mode="reactive",
            )

        planner_steps = 0
        planner_tool_calls = 0
        previous_error: PlannerError | None = None
        # Declared BOLA coverage: "done" is a closed route unit of the ledger, the same function
        # the engine settles on. None for every other run, which keeps the candidate-level rules.
        coverage_ledger = planner_ledger(normalized_spec, normalized_state)
        closed_bola = (
            frozenset() if coverage_ledger is None else coverage_ledger.closed_candidate_ids()
        )
        pending_get = _unfinished_selected_get(
            normalized_state, budgets, self._bola_discovery_registry, coverage_ledger
        )
        routes = self._bola_routes
        self.pending_read_case = None
        self.pending_family_read_case = None
        self.pending_discovery_case = None
        self.pending_bola_cases = {}
        attempted_bola: Any = (
            candidate_attempts(normalized_state) if coverage_ledger is None else closed_bola
        )
        rejected_bola = rejected_same_source_ids(normalized_state)
        completed_intents = {summary.intent_id for summary in normalized_state.summaries}
        # A complete normal GET source is actionable for bounded list collection.
        # An unselected JavaScript route is not: it has no transmitted object ID.
        unselected_account_get = None
        if (self._bola_list_registry is not None
                and min(budgets[0], budgets[3]) >= 1
                and budgets[1] >= 8 and budgets[2] >= 8):
            previously_selected = {
                intent.bola_candidate_id
                for prior in normalized_state.decisions for intent in prior.intents
            }
            unselected_account_get = next((
                candidate for candidate in normalized_state.bola_candidates
                if (self._account_read(candidate)
                    and candidate.candidate_id not in previously_selected
                    and candidate.candidate_id not in attempted_bola)
            ), None)
        family_candidate = None
        family_receipt_case = None
        if min(budgets[0], budgets[3]) >= 1 and budgets[1] >= 8 and budgets[2] >= 8:
            for candidate in normalized_state.bola_candidates:
                if (candidate.candidate_id in attempted_bola
                        or candidate.candidate_id in rejected_bola
                        or (coverage_ledger is None
                            and get_read_investigated(candidate, normalized_state))
                        or not (observed_get_source_ready(candidate)
                                or approved_discovery_get_source_ready(
                                    candidate, self._bola_discovery_registry,
                                ))
                        or self._account_read(candidate)):
                    continue
                prior_case_rounds = sum(
                    intent.bola_candidate_id == candidate.candidate_id
                    and "bola_verify_case" in intent.tools
                    and intent.id in completed_intents
                    for prior in normalized_state.decisions for intent in prior.intents
                )
                if prior_case_rounds >= 2:
                    continue
                case = self._ready_family_case(normalized_state.run_id, candidate)
                if case is not None:
                    family_candidate = candidate
                    family_receipt_case = case
                    break
        if family_candidate is not None:
            pending_get = None  # a reviewed family case is the next bounded task
        discovery_case: dict[str, Any] | None = None
        discovery_blocker: tuple[Any, str] | None = None
        if (routes is not None
                and self._bola_discovery_registry is not None and self._auth_store is not None
                and self._bola_list_registry is not None
                and pending_get is None and family_candidate is None
                and unselected_account_get is None
                and min(budgets[0], budgets[3]) >= 1
                and budgets[1] >= _DISCOVERY_BUDGETS["detail"][0]
                and budgets[2] >= _DISCOVERY_BUDGETS["detail"][1]):
            registry = self._bola_discovery_registry
            for lead in normalized_state.bola_candidates:
                if (lead.method != "GET" or lead.source_kind != "javascript"
                        or lead.candidate_id in closed_bola
                        or routes.account_detail_lead.fullmatch(
                            urlsplit(lead.url).path,
                        ) is None):
                    continue
                origin = urlsplit(lead.url)
                root = f"{origin.scheme}://{origin.netloc}"
                try:
                    account_labels = self._auth_store.verified_account_labels(
                        normalized_state.run_id, root
                    )
                    grounded = registry.list_route_lead(
                        normalized_state.run_id, lead.source_worker_run_id,
                        lead.source_transaction_id, root,
                    )
                except (AttributeError, KeyError, TypeError, ValueError):
                    continue
                if not grounded or len(account_labels) < 2:
                    continue
                account_ids = tuple(account_labels)[:2]
                accounts = tuple(account_labels[account_id] for account_id in account_ids)
                try:
                    receipts = tuple(receipt for receipt in registry.list_receipts(
                        normalized_state.run_id
                    ) if receipt.account_id in account_ids
                        and receipt.js_transaction_id == lead.source_transaction_id)
                except (AttributeError, KeyError, TypeError, ValueError):
                    continue
                stages_done = {
                    tool for prior in normalized_state.decisions for intent in prior.intents
                    if intent.bola_candidate_id == lead.candidate_id
                    and intent.id in completed_intents
                    for tool in intent.tools
                }
                if len({receipt.account_id for receipt in receipts}) < 2:
                    if "bola_seed_account_list" in stages_done:
                        discovery_blocker = (
                            lead, "missing complete approved identity/list receipts"
                        )
                        continue
                    min_steps, min_calls = _DISCOVERY_BUDGETS["list"]
                    if budgets[1] < min_steps or budgets[2] < min_calls:
                        discovery_blocker = (
                            lead, "insufficient remaining budget for approved list discovery"
                        )
                        continue
                    discovery_case = {
                        "phase": "list", "lead": lead, "accounts": accounts,
                        "origin": root, "exact_urls": routes.account_list_grants(root),
                    }
                else:
                    if "bola_seed_account_detail" in stages_done:
                        discovery_blocker = (
                            lead, "missing attested own-detail marker after approved GET"
                        )
                        continue
                    receipt = sorted(receipts, key=lambda item: item.account_id)[0]
                    detail_url = receipt.detail_url
                    discovery_case = {
                        "phase": "detail", "lead": lead,
                        "accounts": accounts, "origin": root,
                        "receipt_id": receipt.receipt_id,
                        "object_id": receipt.object_id,
                        "exact_urls": {detail_url: 1},
                    }
                break
        # A transactions page has no account ID in its JSON body. Its exact
        # account ID comes only from the two earlier attested list receipts;
        # the approved own GET remains a discovery request until captured.
        if (discovery_case is None and routes is not None
                and self._bola_discovery_registry is not None
                and pending_get is None and family_candidate is None
                and min(budgets[0], budgets[3]) >= 1):
            registry = self._bola_discovery_registry
            for lead in normalized_state.bola_candidates:
                if (lead.method != "GET" or lead.source_kind != "javascript"
                        or lead.candidate_id in closed_bola
                        or routes.account_transactions_lead.fullmatch(
                            urlsplit(lead.url).path,
                        ) is None):
                    continue
                origin = urlsplit(lead.url)
                root = f"{origin.scheme}://{origin.netloc}"
                if not registry.transactions_route_lead(
                    normalized_state.run_id, lead.source_worker_run_id,
                    lead.source_transaction_id, root,
                ):
                    continue
                receipts = tuple(
                    receipt for receipt in registry.list_receipts(normalized_state.run_id)
                    if receipt.js_transaction_id == lead.source_transaction_id
                )
                if (
                    len(receipts) != 2
                    or len({receipt.account_id for receipt in receipts}) != 2
                    or len({receipt.object_id for receipt in receipts}) != 2
                    or len({receipt.auth_context_id for receipt in receipts}) != 2
                    or len({receipt.transactions_url for receipt in receipts}) != 2
                ):
                    continue
                stages_done = {
                    tool for prior in normalized_state.decisions for intent in prior.intents
                    if intent.bola_candidate_id == lead.candidate_id
                    and intent.id in completed_intents
                    for tool in intent.tools
                }
                if "bola_seed_account_transactions" in stages_done:
                    discovery_blocker = (
                        lead, "missing two attested own-transactions sources after approved GET"
                    )
                    continue
                if (budgets[1] < _DISCOVERY_BUDGETS["transactions"][0]
                        or budgets[2] < _DISCOVERY_BUDGETS["transactions"][1]):
                    discovery_blocker = (
                        lead, "insufficient remaining budget for approved transactions discovery"
                    )
                    continue
                selected = sorted(receipts, key=lambda item: item.account_id)
                discovery_case = {
                    "phase": "transactions", "lead": lead,
                    "accounts": tuple(receipt.account_id for receipt in selected),
                    "origin": root,
                    "receipt_ids": tuple(receipt.receipt_id for receipt in selected),
                    "exact_urls": {
                        receipt.transactions_url: 1 for receipt in selected
                    },
                }
                # Capture both own pages while the short-lived list receipts
                # remain valid, before scheduling another account case.
                pending_get = None
                unselected_account_get = None
                break
        # Inquiry discovery is conditional: two distinct authenticated
        # subjects must each have a nonempty approved own list. The following
        # source stage repeats /me and list in one worker with own detail so
        # the existing family registry can require independent operator review.
        if (discovery_case is None and routes is not None
                and self._bola_discovery_registry is not None
                and self._bola_family_registry is not None
                and self._auth_store is not None
                and pending_get is None and family_candidate is None
                and min(budgets[0], budgets[3]) >= 1):
            registry = self._bola_discovery_registry
            for lead in normalized_state.bola_candidates:
                if (lead.method != "GET" or lead.source_kind != "javascript"
                        or lead.candidate_id in closed_bola
                        or routes.inquiry_detail_lead.fullmatch(
                            urlsplit(lead.url).path,
                        ) is None):
                    continue
                origin = urlsplit(lead.url)
                root = f"{origin.scheme}://{origin.netloc}"
                if not registry.inquiry_list_route_lead(
                    normalized_state.run_id, lead.source_worker_run_id,
                    lead.source_transaction_id, root,
                ):
                    continue
                accounts = self._auth_store.verified_accounts(
                    normalized_state.run_id, root,
                )
                if len(accounts) < 2:
                    continue
                stages_done = [
                    tool for prior in normalized_state.decisions for intent in prior.intents
                    if intent.bola_candidate_id == lead.candidate_id
                    and intent.id in completed_intents for tool in intent.tools
                ]
                receipts = registry.inquiry_ready_lists(
                    normalized_state.run_id, lead.source_transaction_id,
                )
                if not receipts:
                    if "bola_seed_inquiry_list" in stages_done:
                        discovery_blocker = (
                            lead, "missing two distinct complete inquiry lists",
                        )
                        continue
                    if (budgets[1] < _DISCOVERY_BUDGETS["inquiry_list"][0]
                            or budgets[2] < _DISCOVERY_BUDGETS["inquiry_list"][1]):
                        discovery_blocker = (
                            lead, "insufficient budget for inquiry list discovery",
                        )
                        continue
                    discovery_case = {
                        "phase": "inquiry_list", "lead": lead,
                        "accounts": accounts[:2], "origin": root,
                        "exact_urls": routes.inquiry_list_grants(root),
                    }
                else:
                    source_id = registry.inquiry_family_candidate_id(
                        normalized_state.run_id,
                    )
                    source_rounds = stages_done.count("bola_pin_inquiry_family")
                    if source_rounds >= 2:
                        continue
                    if source_rounds and source_id is None:
                        discovery_blocker = (
                            lead, "independent inquiry source review unavailable",
                        )
                        continue
                    if (budgets[1] < _DISCOVERY_BUDGETS["inquiry_family"][0]
                            or budgets[2] < _DISCOVERY_BUDGETS["inquiry_family"][1]):
                        discovery_blocker = (
                            lead, "insufficient budget for inquiry source review",
                        )
                        continue
                    receipt = receipts[source_rounds]
                    discovery_case = {
                        "phase": "inquiry_family", "lead": lead,
                        "accounts": tuple(item.account_id for item in receipts),
                        "origin": root, "receipt_id": receipt.receipt_id,
                        "object_id": receipt.object_id,
                        "exact_urls": routes.inquiry_family_grants(root, receipt.detail_url),
                    }
                break
        receipt_case: dict[str, Any] | None = None
        list_collection_needed = False
        if pending_get is not None and self._bola_list_registry is not None:
            completed_ids = {summary.intent_id for summary in normalized_state.summaries}
            list_collection_needed = not any(
                intent.bola_candidate_id == pending_get.candidate_id
                and "bola_pin_account_list" in intent.tools
                and intent.id in completed_ids
                for prior in normalized_state.decisions for intent in prior.intents
            )
            receipts = self._bola_list_registry.list_receipts(
                normalized_state.run_id, pending_get.candidate_id
            )
            if len(receipts) == 2:
                try:
                    urls = self._bola_list_registry.derive_pair(
                        normalized_state.run_id, pending_get.candidate_id, pending_get.url,
                        receipts[0].receipt_id, receipts[1].receipt_id,
                    )
                except ValueError:
                    pass
                else:
                    receipt_case = {
                        "candidate_id": pending_get.candidate_id,
                        "template": pending_get.url,
                        "owner_receipt_id": receipts[0].receipt_id,
                        "requester_receipt_id": receipts[1].receipt_id,
                        "owner_url": urls[0],
                        "requester_url": urls[1],
                        "owner_account_id": receipts[0].account_id,
                        "requester_account_id": receipts[1].account_id,
                    }
        if pending_get is not None and self._bola_list_registry is not None:
            if receipt_case is None:
                briefs.append(Message(
                    "user", f"Selected GET candidate {pending_get.candidate_id} at "
                    f"{pending_get.url} has no complete pinned owner/requester account-list "
                    "receipt pair. " + (
                        "Collect and pin exact identity and account lists in one bounded "
                        "worker before the case round. "
                        + _list_collection_brief(pending_get, _required(routes))
                        if list_collection_needed else
                        "A bounded collection was already attempted; give a specific "
                        "terminal REVIEW blocker."
                    )
                ))
            else:
                briefs.append(Message(
                    "user", f"Selected GET candidate {pending_get.candidate_id} has pinned "
                    f"list receipts {receipt_case['owner_receipt_id']} and "
                    f"{receipt_case['requester_receipt_id']}. Exact derived owner URL: "
                    f"{receipt_case['owner_url']}; requester URL: "
                    f"{receipt_case['requester_url']}. Request only owner GET twice and "
                    "requester GET once. Acquire both account contexts and collect the "
                    "owner, own, cross sequence in one worker, then bola_verify_case."
                ))
        elif unselected_account_get is not None and family_candidate is None:
            # First collection round: without this brief the first decision is
            # rejected by _list_collection_issue and only the retry explains why.
            briefs.append(Message(
                "user", f"GET BOLA candidate {unselected_account_get.candidate_id} at "
                f"{unselected_account_get.url} has no pinned owner/requester account-list "
                "receipt pair yet. Collect and pin exact identity and account lists in "
                "one bounded worker before the case round. "
                + _list_collection_brief(unselected_account_get, _required(routes))
            ))
        if family_candidate is not None and family_receipt_case is not None:
            briefs.append(Message(
                "user", f"Reviewed normal GET candidate {family_candidate.candidate_id} "
                f"for exact route {family_candidate.url} has a fresh, family-scoped A/B "
                "receipt pair. Select this candidate as the first bola_idor intent; "
                "request only the exact owner GET twice and requester GET once: "
                f"{family_receipt_case['owner_url']} and "
                f"{family_receipt_case['requester_url']}. Acquire both authenticated "
                "contexts, collect owner baseline, requester-own baseline, cross GET "
                "in one worker, then call bola_verify_case with the original receipts. "
                "A failed baseline forbids the cross request."
            ))
        if discovery_case is not None:
            lead = discovery_case["lead"]
            phase = discovery_case["phase"]
            routes = _required(routes)
            if phase == "list":
                briefs.append(Message(
                    "user", f"JS-grounded BOLA account route {lead.candidate_id} "
                    f"({lead.url}) has two verified account contexts. Assign one "
                    "bola_idor bootstrap worker, bound to this lead, using "
                    "http_request, auth_context_handoff, bola_seed_account_list. "
                    f"Acquire contexts for {discovery_case['accounts'][0]} and "
                    f"{discovery_case['accounts'][1]}. Request only exact GET grants "
                    f"{routes.identity_url(discovery_case['origin'])} (2) and "
                    f"{routes.account_list_url(discovery_case['origin'])} (2). In this worker "
                    "capture identity and singleton list for each context, then pin "
                    "each with bola_seed_account_list. Do not request a detail or cross GET."
                ))
            elif phase == "inquiry_list":
                briefs.append(Message(
                    "user", f"JS-grounded inquiry detail route {lead.candidate_id} "
                    "has two verified account contexts. Assign one bola_idor "
                    "discovery worker with http_request, auth_context_handoff, "
                    "bola_seed_inquiry_list. Request only exact GET grants "
                    f"{discovery_case['exact_urls']}. For each account acquire its "
                    f"context, capture {routes.identity_path} and its own "
                    f"{routes.inquiry_list_path} "
                    "complete nonempty first page, then pin the two pairs. "
                    "A missing or empty list is REVIEW; do not invent an inquiry ID."
                ))
            elif phase == "inquiry_family":
                briefs.append(Message(
                    "user", f"Inquiry source stage for JS lead {lead.candidate_id} "
                    f"has list receipt {discovery_case['receipt_id']}. Assign one "
                    "bola_idor worker with http_request, auth_context_handoff, "
                    "bola_pin_inquiry_family and only exact GET grants "
                    f"{discovery_case['exact_urls']}. Acquire this receipt's "
                    "context and capture /me, own inquiry list, then its exact "
                    "own detail consecutively in the SAME worker. Call "
                    "bola_pin_inquiry_family with those transaction IDs. It asks "
                    "the independent operator to review the source; denial is REVIEW. "
                    "Do not send cross-user GET during discovery."
                ))
            elif phase == "detail":
                detail_url = next(iter(discovery_case["exact_urls"]))
                briefs.append(Message(
                    "user", f"BOLA account discovery lead {lead.candidate_id} has "
                    f"an attested singleton list receipt {discovery_case['receipt_id']}. "
                    "Assign one bola_idor worker with http_request, "
                    "auth_context_handoff, bola_seed_account_detail and only one "
                    f"exact GET approval for {detail_url}. Acquire the receipt's "
                    "account context, GET this exact own detail URL, then pin with "
                    "bola_seed_account_detail. Do not send a cross request in this stage."
                ))
            else:
                briefs.append(Message(
                    "user", f"BOLA account transactions lead {lead.candidate_id} has "
                    "two attested account-list receipts. Assign one bola_idor worker "
                    "with http_request, auth_context_handoff, "
                    "bola_seed_account_transactions and only the two exact GET "
                    f"approvals {discovery_case['exact_urls']}. Acquire each receipt's "
                    "account context, GET its own transactions URL, and pin each "
                    "capture with its corresponding receipt ID. This is approved "
                    "discovery, not a previously observed UI request or ownership "
                    "proof. Do not send a cross request in this stage."
                ))
        elif discovery_blocker is not None:
            lead, reason = discovery_blocker
            briefs.append(Message(
                "user", f"Account discovery lead {lead.candidate_id} ({lead.url}) "
                f"remains REVIEW: {reason}. Continue another independent route if "
                "available; a terminal decision must name this lead and blocker."
            ))
        pi_round: PiRound | None = None
        if pi_mode:
            pi_round = self._pi_round(
                normalized_spec, normalized_state, round_index, messages, original_payload,
                briefs, event_sink,
            )
            messages = pi_round.messages
            # Summary requests are planner steps of this round.
            planner_steps += pi_round.summary_requests
        # For a model that resumes sessions or replays the transcript this may be the previous
        # round's conversation plus one state update instead of the two messages built above
        # (see round_session); the round's briefs follow either form. A pi_compaction round is
        # never a round_session conversation: it is its own (`resumable=False`).
        messages = turn.start(
            messages, original_payload, round_index=round_index,
            resumable=not normalized_spec.constraints.planner_tools and not pi_mode,
            recorded=(
                _recorded_decision(
                    normalized_state.decisions[-1], normalized_state.decisions[-1].round_index
                )
                if normalized_state.decisions else None
            ),
            fits=lambda candidate, share: input_budget is None or (
                estimate_client_input_tokens(self._model, candidate, []) <= input_budget * share
            ),
            instructions=briefs,
            # Iter43 rule R: a withdrawal or a newly matching decision summary makes the
            # round a snapshot, so no earlier message carries the withheld text.
            release_stamp=planner_release_stamp(normalized_state),
            # BUG-29: only with the same rule D needles is a round continued; replayed
            # model text that rule D matches is withheld instead of forcing a snapshot.
            needles=planner_needles(normalized_state),
        )
        # pi_compaction trusts the provider usage of a decision only when its request was the
        # round's own messages (no correction turn, nudge or projection was added).
        sent_length = len(messages)
        context_recovery = PlannerContextRecovery(
            prompt_cache_key=turn.prompt_cache_key,
            rebase=turn.rebase if turn.continued else None,
        )
        observed_http_urls = {
            activity.target
            for summary in normalized_state.summaries
            for activity in summary.tool_activities
            if activity.tool_name in {"http_request", "http_send"}
            and activity.status.value == "ok" and activity.target
            and activity.call_id in summary.transaction_ids
        }
        # Stage-2 partial salvage: the latest rejected continue decision (after the Stage-1
        # repairs) of this round. Used only when a correction retry fails in the model or the
        # retries run out; the reduced decision then passes the same validation and
        # post-validation below, and any rejection raises the original error (fail closed).
        # The candidate is cleared whenever a later response supersedes it: an XSS workflow
        # rejection, a parseable terminal decision, or a response that passes validation.
        salvage_source: Any = None
        salvage_call: object | None = None  # private exchange record of salvage_source
        salvage_error: PlannerError | None = None
        salvage: IntentSalvage | None = None
        salvage_attempt = 0
        excluded_streak = 0  # consecutive attempts whose every own ID was id_excluded
        # Iteration 29: one minimal-context retry per round after a model refusal (lineage only).
        minimal_context_retried = False
        requests_sent = 0

        def request_sent() -> None:
            """Each request the client actually sends: one planner_round_shape.

            Reported by the client itself (`protocols.observe_model_sends`), not inferred from
            the model steps the round is charged: an adapter retry is a second send, a request
            refused before it was sent (deadline preflight, an OAuth token that could not be
            obtained, an input too large to send) is none, and a deadline that ends during a
            retry backoff leaves only the sends already made. A client that does not report its
            sends records no event.
            """
            nonlocal requests_sent
            requests_sent += 1
            if event_sink is not None and (shape := turn.shape()) is not None:
                # What share of this request repeats the previous round's request and reply,
                # so expected and observed prefix-cache reuse compare from the run.
                event_sink.emit(
                    EventType.GUARD, kind="planner_round_shape", scope="planner",
                    round_index=round_index, request=requests_sent,
                    projected=context_recovery.projected, **shape,
                )

        tally = _CostTally(event_sink)
        # One extra iteration checks a salvage started after the last attempt.
        for attempt in range(1, _MAX_DECISION_ATTEMPTS + 2):
            if salvage_error is None:
                if attempt > _MAX_DECISION_ATTEMPTS:
                    break
                steps_left = (
                    normalized_spec.constraints.max_planner_steps_per_round - planner_steps
                )
                if steps_left < 1:
                    break
                attempt_spec = replace(
                    normalized_spec,
                    constraints=replace(
                        normalized_spec.constraints,
                        max_planner_steps_per_round=steps_left,
                        max_planner_tool_calls_per_round=(
                            normalized_spec.constraints.max_planner_tool_calls_per_round
                            - planner_tool_calls
                        ),
                    ),
                )
                tallied = (tally.steps, tally.tool_calls)
                try:
                    with observe_model_sends(self._model, request_sent):
                        content, steps, calls = run_planner_conversation(
                            self._model,
                            self._catalog,
                            attempt_spec,
                            messages,
                            executor=executor,
                            event_sink=tally,
                            run_id=normalized_state.run_id,
                            error_cls=PlannerError,
                            # A pi_compaction conversation keeps messages[1] as it is once it
                            # holds more than the round's own first payload.
                            reproject_initial_user=(
                                reproject_initial_user
                                if pi_round is None or pi_round.initial_only else None
                            ),
                            context_recovery=context_recovery,
                            output_guard=self._output_guard,
                        )
                except PlannerError as exc:
                    if isinstance(exc, PlannerRoundBudgetExhausted):
                        exc.steps += planner_steps
                        exc.tool_calls += planner_tool_calls
                    refused_steps = tally.steps - tallied[0]
                    if (
                        lineage
                        and not minimal_context_retried
                        and is_model_refusal(exc)
                        # The retry is the next ordinary attempt and model step of this round:
                        # it needs one of each left, and never extends either cap.
                        and attempt < _MAX_DECISION_ATTEMPTS
                        and planner_steps + refused_steps
                        < normalized_spec.constraints.max_planner_steps_per_round
                    ):
                        minimal_context_retried = True
                        # The retry replaces the round's state message, so the round first
                        # takes its whole-state form; a minimal state is never extended.
                        context_recovery.rebase_session()
                        turn.discard()
                        if self._retry_with_minimal_context(
                            messages, decision_messages, context_recovery, event_sink,
                            attempt=attempt, error=exc,
                        ):
                            planner_steps += refused_steps
                            planner_tool_calls += tally.tool_calls - tallied[1]
                            continue
                    if previous_error is None:
                        raise
                    if event_sink is not None:
                        event_sink.emit(
                            EventType.MODEL_ERROR,
                            phase="planner_decision_retry",
                            attempt=attempt,
                            error=str(exc),
                            retrying=False,
                        )
                    error_type = (
                        XssWorkflowPlanError
                        if isinstance(previous_error, XssWorkflowPlanError)
                        else PlannerError
                    )
                    error = error_type(f"{previous_error}; retry failed: {exc}")
                    # A round budget stop keeps its engine classification, an XSS workflow
                    # rejection its XSS review stop, and an explicit model refusal is final;
                    # only a model or transport failure of the retry falls back to salvage.
                    salvage = (
                        None
                        if isinstance(exc, (PlannerRoundBudgetExhausted, PlannerRefusalError))
                        or isinstance(previous_error, XssWorkflowPlanError)
                        else self._salvage_intents(
                            normalized_spec, normalized_state, salvage_source,
                            round_index=round_index, intent_context=intent_context,
                            lineage_handoff=lineage_handoff,
                        )
                    )
                    if salvage is None:
                        raise error from exc
                    error.__cause__ = exc
                    salvage_error, content, salvage_attempt = error, salvage.content, attempt
                    planner_steps += tally.steps - tallied[0]
                    planner_tool_calls += tally.tool_calls - tallied[1]
                else:
                    planner_steps += steps
                    planner_tool_calls += calls
            repairs: list[str] = []
            try:
                decision = self._parse_decision(
                    normalized_spec,
                    content,
                    normalized_state,
                    remaining_intents=remaining_intents,
                    remaining_steps=remaining_steps,
                    remaining_tool_calls=remaining_tool_calls,
                    round_index=round_index,
                    planner_steps=planner_steps,
                    planner_tool_calls=planner_tool_calls,
                    repairs_out=repairs,
                    intent_context=intent_context,
                    lineage_handoff=lineage_handoff,
                    # A salvaged decision is checked against the ORIGINAL batch's IDs.
                    round_intent_ids=(
                        salvage.round_intent_ids
                        if salvage_error is not None and salvage is not None
                        else None
                    ),
                )
            except PlannerError as exc:
                if salvage_error is not None:
                    # The salvaged decision is not a model response: no exchange outcome.
                    # An XSS workflow rejection keeps its own type (the engine's XSS review).
                    if isinstance(exc, XssWorkflowPlanError):
                        raise
                    raise salvage_error from exc
                rejected_call = decision_outcome(self._model, "invalid", "rejected")
                _emit_repairs(event_sink, attempt, repairs, payload_valid=False)
                excluded_streak = (
                    excluded_streak + 1
                    if intent_context is not None and lineage_own_ids_all_excluded(
                        content, normalized_spec, self._loop_limits, intent_context
                    )
                    else 0
                )
                # Every own ID excluded twice running is a host exclusion condition (for
                # example an incomplete run-secret index), not a planner mistake a retry fixes.
                breaker_tripped = excluded_streak >= _EXCLUDED_ID_BREAKER_ATTEMPTS
                can_retry = not breaker_tripped and attempt < _MAX_DECISION_ATTEMPTS and (
                    planner_steps < normalized_spec.constraints.max_planner_steps_per_round
                )
                retry_delay = in_round_retry_delay(attempt)
                deadline_error = (
                    in_round_retry_deadline_error(retry_delay, "planner decision validation")
                    if can_retry
                    else None
                )
                will_retry = can_retry and deadline_error is None
                if event_sink is not None:
                    event_sink.emit(
                        EventType.MODEL_ERROR,
                        phase="planner_decision_validation",
                        attempt=attempt,
                        error=str(exc),
                        retrying=will_retry,
                        planner_steps=planner_steps,
                        planner_tool_calls=planner_tool_calls,
                        **({"retry_delay_s": retry_delay} if will_retry else {}),
                    )
                if breaker_tripped:
                    raise LineageFault(SnapshotFault.EXCLUSION) from exc
                if isinstance(exc, XssWorkflowPlanError):
                    salvage_source = salvage_call = None
                else:
                    candidate = self._continue_candidate(normalized_spec, content)
                    if candidate is not _UNPARSEABLE:
                        salvage_source = candidate
                        salvage_call = rejected_call if candidate is not None else None
                if not can_retry and not isinstance(exc, XssWorkflowPlanError):
                    salvage = self._salvage_intents(
                        normalized_spec, normalized_state, salvage_source,
                        round_index=round_index, intent_context=intent_context,
                        lineage_handoff=lineage_handoff,
                    )
                    if salvage is None:
                        raise
                    salvage_error, content, salvage_attempt = exc, salvage.content, attempt
                    continue
                if not can_retry:
                    raise
                if deadline_error is not None:
                    raise DeadlineExceeded(deadline_error) from exc
                previous_error = exc
                sleep_in_round_retry(retry_delay)
                messages.extend(
                    (
                        Message("assistant", content),
                        Message(
                            "user",
                            "The previous planner decision was rejected: "
                            f"{exc}. Return a corrected JSON decision for this same round. "
                            "Return exactly one complete JSON object with no markdown, "
                            "second value, or trailing characters after its closing brace. "
                            "Fix every listed error; keep valid fields unchanged. "
                            + _RETRY_NEW_IDS[lineage],
                        ),
                    )
                )
            else:
                excluded_streak = 0
                if salvage_error is None:
                    # A response that passes validation supersedes any earlier candidate;
                    # a later post-check or gate retry must not resurrect it.
                    salvage_source = salvage_call = None
                    _emit_repairs(event_sink, attempt, repairs, payload_valid=True)
                initial_get = next((candidate for candidate in normalized_state.bola_candidates
                    if self._account_read(candidate)
                    and candidate.candidate_id not in closed_bola and any(
                        intent.bola_candidate_id == candidate.candidate_id
                        for intent in decision.intents)
                    and not any(intent.bola_candidate_id == candidate.candidate_id
                                for prior in normalized_state.decisions for intent in prior.intents)
                ), None) if self._bola_list_registry is not None else None
                if (initial_get is None and pending_get is None
                        and family_candidate is None):
                    initial_get = unselected_account_get
                issue = ""
                excluded_round_ids: frozenset[str] = frozenset()
                rejected_selected = next((
                    candidate for candidate in normalized_state.bola_candidates
                    if candidate.candidate_id in rejected_bola
                    and any(intent.bola_candidate_id == candidate.candidate_id
                            for intent in decision.intents)
                ), None)
                if family_candidate is not None and family_receipt_case is not None:
                    issue = _selected_get_issue(
                        decision, family_candidate, observed_http_urls,
                        (family_receipt_case["owner_url"],
                         family_receipt_case["requester_url"]),
                    )
                if pending_get:
                    if receipt_case is not None:
                        issue = _selected_get_issue(
                            decision, pending_get, observed_http_urls,
                            (receipt_case["owner_url"], receipt_case["requester_url"]),
                        )
                    elif self._bola_list_registry is None:
                        issue = _selected_get_issue(decision, pending_get, observed_http_urls)
                    elif list_collection_needed:
                        issue = _list_collection_issue(
                            decision, pending_get, _required(routes),
                        )
                    elif not (
                        decision.action is not PlannerAction.CONTINUE
                        and pending_get.candidate_id in decision.summary
                        and "REVIEW" in decision.summary
                        and any(word in decision.summary.lower() for word in (
                            "missing", "unavailable", "blocked", "no observed"
                        ))
                    ):
                        issue = "missing pinned owner/requester account-list receipts"
                if initial_get is not None and not issue:
                    issue = _list_collection_issue(decision, initial_get, _required(routes))
                if discovery_case is not None and not issue:
                    issue = _discovery_issue(
                        decision, discovery_case["lead"], discovery_case["phase"],
                        discovery_case["exact_urls"],
                    )
                js_selected = next((candidate for candidate in normalized_state.bola_candidates
                    if candidate.source_kind == "javascript" and any(
                        intent.bola_candidate_id == candidate.candidate_id
                        for intent in decision.intents
                    ) and (discovery_case is None
                           or candidate.candidate_id != discovery_case["lead"].candidate_id)), None)
                if js_selected is not None:
                    issue = "JavaScript route is a lead without a saved normal request"
                unready_family = next((candidate for candidate in normalized_state.bola_candidates
                    if candidate.method == "GET"
                    and not self._account_read(candidate)
                    and candidate != family_candidate
                    and (discovery_case is None or candidate != discovery_case["lead"])
                    and any(intent.bola_candidate_id == candidate.candidate_id
                            for intent in decision.intents)
                ), None)
                if unready_family is not None:
                    issue = "GET candidate lacks a reviewed family source and exact A/B receipts"
                if rejected_selected is not None:
                    issue = "same-source planner case already recorded REVIEW"
                if (not issue and discovery_blocker is not None
                        and decision.action is not PlannerAction.CONTINUE):
                    lead, reason = discovery_blocker
                    if (lead.candidate_id not in decision.summary
                            or "REVIEW" not in decision.summary
                            or reason not in decision.summary):
                        issue = "terminal omits the blocked discovery route and REVIEW reason"
                if issue and salvage_error is not None:
                    raise salvage_error
                if issue:
                    blocked_candidate = (
                        rejected_selected or family_candidate or pending_get or initial_get
                        or (discovery_case["lead"] if discovery_case is not None else None)
                        or (discovery_blocker[0] if discovery_blocker is not None else None)
                        or js_selected
                        or unready_family
                    )
                    decision_outcome(self._model, "valid", "rejected")
                    if (
                        attempt < _MAX_DECISION_ATTEMPTS
                        and planner_steps < normalized_spec.constraints.max_planner_steps_per_round
                    ):
                        if discovery_case is not None:
                            phase = discovery_case["phase"]
                            min_steps, min_calls = _DISCOVERY_BUDGETS[phase]
                            retry_instruction = (
                                f"For this {phase} discovery stage, the harness supplies "
                                "the stage's tools; use max_steps >= "
                                f"{min_steps} and max_tool_calls >= {min_calls}. "
                                "Request only the exact "
                                f"GET grants {discovery_case['exact_urls']}; do not "
                                "send a cross request."
                            )
                        else:
                            retry_instruction = (
                                "Return one intent bound to this candidate with profile_id="
                                "bola_idor and exact narrow GET permissions. "
                                + ("For initial collection, request only exact "
                                   f"{routes.account_list_path} and {routes.identity_path} "
                                   "GET grants. " if routes is not None else "")
                                + "For a case, use the pinned receipt URLs, owner baseline, "
                                "requester own baseline and cross GET; the harness "
                                "supplies the verifier tool."
                            )
                        wait_before_in_round_retry(
                            in_round_retry_delay(attempt), "planner GET case"
                        )
                        messages.extend((
                            Message("assistant", content),
                            Message("user", (
                                f"The selected GET case {blocked_candidate.candidate_id} "
                                f"at exact route {blocked_candidate.url} remains "
                                f"unassessed: {issue}. "
                                f"{retry_instruction} "
                                "Never guess IDs or claim "
                                "PASS/FAIL without verifier evidence. If unavailable, return "
                                "a terminal REVIEW summary naming this candidate and the "
                                "specific missing evidence. An unrelated intent does not "
                                "complete this case."
                            )),
                        ))
                        continue
                    decision = replace(
                        decision, action=PlannerAction.COMPLETE, intents=(),
                        permission_requests=(), permission_intents={},
                        summary=(f"REVIEW {blocked_candidate.candidate_id} "
                                 f"{blocked_candidate.url}: planner_case_rejected; "
                                 "missing candidate-specific owner/requester baselines, "
                                 "cross GET, and bola_verify_case evidence"),
                        proposed_outcome="incomplete",
                    )
                    excluded_round_ids = frozenset({blocked_candidate.candidate_id})
                elif (family_candidate is not None and family_receipt_case is not None
                      and decision.action is PlannerAction.CONTINUE):
                    decision = _bind_get_case(decision, family_candidate)
                    decision = self._stamp_tools(
                        decision, family_candidate.candidate_id, _READ_CASE_TOOLS,
                    )
                    decision = replace(decision, intents=tuple(
                        replace(intent, instructions=(
                            intent.instructions + "\nReviewed normal GET source: "
                            f"candidate={family_candidate.candidate_id}, "
                            f"family={family_receipt_case['family']}, "
                            f"source_transaction={family_candidate.source_transaction_id}, "
                            f"source_request_sha256={family_candidate.source_request_sha256}, "
                            f"review_ref={family_receipt_case['reviewed_read_ref']}. "
                            "Pinned family receipts: "
                            f"owner={family_receipt_case['owner_receipt_id']}, "
                            f"requester={family_receipt_case['requester_receipt_id']}. "
                            f"Exact owner URL {family_receipt_case['owner_url']}; "
                            f"exact requester URL {family_receipt_case['requester_url']}. "
                            f"Use case_id={family_candidate.candidate_id} and these original "
                            "receipt IDs in bola_verify_case. Do not infer ownership "
                            "from the normal source or receipts."
                        )) if intent.bola_candidate_id == family_candidate.candidate_id
                        else intent for intent in decision.intents
                    ))
                    self.pending_family_read_case = {
                        **family_receipt_case,
                        "intent_id": next(
                            intent.id for intent in decision.intents
                            if intent.bola_candidate_id == family_candidate.candidate_id
                        ),
                    }
                    self.pending_bola_cases[self.pending_family_read_case["intent_id"]] = {
                        **self.pending_family_read_case, "kind": "family_read",
                    }
                elif (discovery_case is not None
                      and decision.action is PlannerAction.CONTINUE):
                    lead = discovery_case["lead"]
                    phase = discovery_case["phase"]
                    decision = self._stamp_tools(
                        decision, lead.candidate_id, _DISCOVERY_STAGE_TOOLS[phase],
                    )
                    decision = replace(decision, intents=tuple(
                        replace(intent, instructions=(
                            intent.instructions + "\nApproved BOLA discovery stage "
                            f"{phase}; JS lead={lead.candidate_id}, "
                            f"JS source worker={lead.source_worker_run_id}, "
                            f"JS transaction={lead.source_transaction_id}. "
                            f"Exact allowed GETs: {discovery_case['exact_urls']}. "
                            + (
                                f"Use accounts {discovery_case['accounts'][0]} and "
                                f"{discovery_case['accounts'][1]} separately. "
                                "Pin each identity+list pair before worker teardown. "
                                + ("Both inquiry lists must be complete and nonempty. "
                                   if phase == "inquiry_list" else "")
                                if phase in {"list", "inquiry_list"} else
                                f"Use receipt_id={discovery_case['receipt_id']} and "
                                f"object_id={discovery_case['object_id']}. "
                                + ("Require independent operator review and pin the "
                                 "same-worker /me, list and own detail. "
                                 if phase == "inquiry_family" else
                                 "Pin the own detail after its complete response. ")
                                if phase in {"detail", "inquiry_family"} else
                                f"Use receipt IDs {discovery_case['receipt_ids']} for "
                                "their corresponding exact own transactions GETs. "
                                "Pin both complete JSON pages with "
                                "bola_seed_account_transactions. The page body has no "
                                "account ID; this is only request provenance. "
                            )
                            + "The discovery stage does not assess cross-user access."
                        )) if intent.bola_candidate_id == lead.candidate_id else intent
                        for intent in decision.intents
                    ))
                    self.pending_discovery_case = {
                        **discovery_case,
                        "intent_id": next(
                            intent.id for intent in decision.intents
                            if intent.bola_candidate_id == lead.candidate_id
                        ),
                        "run_id": normalized_state.run_id,
                    }
                    self.pending_bola_cases[self.pending_discovery_case["intent_id"]] = {
                        **self.pending_discovery_case, "kind": "discovery",
                    }
                elif pending_get and decision.action is PlannerAction.CONTINUE and receipt_case:
                    decision = _bind_get_case(decision, pending_get)
                    decision = self._stamp_tools(
                        decision, pending_get.candidate_id, _READ_CASE_TOOLS,
                    )
                    decision = replace(decision, intents=tuple(
                            replace(intent, instructions=(
                                intent.instructions + "\nPinned list receipts: "
                                f"owner={receipt_case['owner_receipt_id']}, "
                                f"requester={receipt_case['requester_receipt_id']}. "
                                f"Exact owner URL {receipt_case['owner_url']}; "
                                f"exact requester URL {receipt_case['requester_url']}. "
                                f"Use case_id={pending_get.candidate_id} and both original "
                                "receipt IDs in bola_verify_case. Do not infer ownership "
                                "from these observations."
                            )) if intent.bola_candidate_id == pending_get.candidate_id
                            else intent for intent in decision.intents
                    ))
                    self.pending_read_case = {
                        **receipt_case,
                        "intent_id": next(
                            intent.id for intent in decision.intents
                            if intent.bola_candidate_id == pending_get.candidate_id
                        ),
                        "run_id": normalized_state.run_id,
                    }
                    self.pending_bola_cases[self.pending_read_case["intent_id"]] = {
                        **self.pending_read_case, "kind": "read",
                    }
                elif (initial_get is not None or
                      (pending_get is not None and list_collection_needed)) and \
                        decision.action is PlannerAction.CONTINUE:
                    collection_candidate = initial_get or pending_get
                    decision = self._stamp_tools(
                        decision, collection_candidate.candidate_id, _LIST_COLLECTION_TOOLS,
                    )
                    decision = replace(decision, intents=tuple(
                        replace(intent, instructions=(
                            intent.instructions + "\nSelected GET BOLA candidate "
                            f"{collection_candidate.candidate_id}; exact route "
                            f"{collection_candidate.url}. "
                            f"Collect exact GET {_required(routes).identity_path} and "
                            f"GET {_required(routes).account_list_path} under each of the "
                            "two separately acquired "
                            "accounts. Call bola_pin_account_list for each account using "
                            "this worker's identity and list transaction IDs. Pin before "
                            "worker teardown. List collection does not complete object "
                            "authorization assessment or establish ownership."
                        )) if intent.bola_candidate_id == collection_candidate.candidate_id
                        else intent for intent in decision.intents
                    ))
                elif (pending_get is not None and decision.action is PlannerAction.CONTINUE
                      and self._bola_list_registry is None):
                    decision = _bind_get_case(decision, pending_get)
                    decision = self._stamp_tools(
                        decision, pending_get.candidate_id, _READ_CASE_TOOLS,
                    )
                elif pending_get is not None and decision.action is not PlannerAction.CONTINUE:
                    decision = replace(decision, proposed_outcome="incomplete")
                decision = self._append_ready_family_reads(
                    decision, normalized_state, budgets,
                    exclude_candidate_ids=excluded_round_ids,
                    ledger=coverage_ledger,
                )
                if any(intent.profile_id not in self.snapshot.profiles
                       for intent in decision.intents):
                    raise PlannerError("decision contains a profile outside the selected scan")
                if decision.action is PlannerAction.COMPLETE:
                    missing = _missing_selected_scan_profiles(normalized_spec, normalized_state)
                    if missing:
                        decision = replace(
                            decision,
                            action=PlannerAction.ABORT,
                            permission_requests=(),
                            permission_intents={},
                            proposed_outcome="incomplete",
                            summary=decision.summary + "; selected scan categories not assessed: "
                            + ", ".join(missing),
                        )
                # Opt-in frontier coverage gate: only COMPLETE is gated; ABORT always passes.
                if gate is not None and frontier is not None and (
                    decision.action is PlannerAction.COMPLETE
                ):
                    verdict = gate_verdict(
                        gate, frontier, stagnant, budget_left=budget_left(budgets)
                    )
                    can_reprompt = (
                        not gate_reprompted
                        and attempt < _MAX_DECISION_ATTEMPTS
                        and planner_steps
                        < normalized_spec.constraints.max_planner_steps_per_round
                    )
                    if verdict.reject and can_reprompt:
                        gate_reprompted = True
                        self.frontier_gate_overrides += 1
                        decision_outcome(self._model, "valid", "rejected")
                        wait_before_in_round_retry(
                            in_round_retry_delay(attempt), "planner frontier gate"
                        )
                        messages.extend((
                            Message("assistant", content),
                            Message("user", reprompt_text(verdict, frontier, gate.top_k)),
                        ))
                        continue
                    decision = replace(decision, summary=(
                        decision.summary + "; "
                        + verdict.note(
                            overrides=self.frontier_gate_overrides,
                            declined=verdict.reject,
                        )
                    ))
                # JavaScript route hints cannot be inspected in a fresh worker:
                # api_inventory/http_extract only see that worker's captures.
                # Keep them as unresolved leads until a normal request is
                # captured; otherwise one empty worker is spent per hint and
                # login/discovery work is starved by the intent budget.
                if salvage is not None and salvage_error is not None:
                    if decision.action is not PlannerAction.CONTINUE or not decision.intents:
                        raise salvage_error
                    if event_sink is not None:
                        event_sink.emit(
                            EventType.GUARD,
                            kind="planner_intents_salvaged",
                            scope="planner",
                            attempt=salvage_attempt,
                            kept=list(salvage.kept),
                            dropped=[
                                {"intent": label, "reason": reason}
                                for label, reason in salvage.dropped
                            ],
                            error=str(salvage_error),
                        )
                    # The private exchange of the source response is marked salvaged when the
                    # engine accepts this decision (its validation stays invalid).
                    await_salvaged_decision(self._model, decision, salvage_call)
                    if pi_round is not None:
                        pi_round.accept(
                            content, usage=None, fallback_shape=_decision_shape_of(decision),
                        )
                    return decision
                if event_sink is None:
                    decision_outcome(self._model, "valid", "accepted")
                else:
                    decision_outcome(self._model, "valid", "validated", pending=decision)
                turn.accept(
                    content, sent_as_written=not context_recovery.projected,
                    decision=_recorded_decision(decision, round_index),
                )
                if pi_round is not None:
                    pi_round.accept(
                        content,
                        usage=(
                            tally.last_usage
                            if len(messages) == sent_length and not context_recovery.projected
                            else None
                        ),
                        fallback_shape=_decision_shape_of(decision),
                    )
                return decision
        raise PlannerError("planner step budget exhausted before a valid decision")

    def _pi_round(
        self,
        spec: ObjectiveSpec,
        state: ExplorationState,
        round_index: int,
        messages: list[Message],
        payload: Mapping[str, Any],
        briefs: list[Message],
        event_sink: EventSink | None,
    ) -> PiRound:
        """The round's pi_compaction conversation (Iter53, `planner.pi_compaction`).

        A compaction that cannot keep the request within the context window is a planner
        error of the round; a failed compaction of a request that still fits is reported as a
        `guard` event and the round continues uncompacted. Every summary request is a planner
        step of the round (its cost and token usage reach the sink); summaries may use every
        step but the one the decision needs. Compaction also runs when the client's own
        preflight estimate is over the client's input budget, so it is never refused first.
        """

        def on_event(**data: Any) -> None:
            if event_sink is not None:
                event_sink.emit(
                    EventType.GUARD, kind=PI_COMPACTION_EVENT_KIND, scope="planner", **data,
                )

        record_usage = getattr(event_sink, "_record_planner_usage", None)
        record_cost = getattr(event_sink, "_record_planner_cost", None)
        input_budget = input_token_budget(getattr(self._model, "model_config", None))
        tool_names = spec.constraints.planner_tools
        schemas = RestrictedCatalog(self._catalog, tool_names).schemas() if tool_names else []

        def client_over(request: Sequence[Message]) -> bool:
            return input_budget is not None and (
                estimate_client_input_tokens(self._model, request, schemas) > input_budget
            )

        try:
            return self._pi_transcripts.begin(
                state.run_id,
                decisions=state.decisions,
                payload=payload,
                round_index=round_index,
                system_prompt=messages[0].content,
                initial_content=messages[1].content,
                withholding=pi_withholding(state),
                model=self._model,
                settings=PiCompactionSettings.from_config(
                    spec.pi_compaction, context_mode=spec.constraints.context_mode
                ),
                extra_messages=briefs,
                on_event=on_event,
                on_usage=record_usage,
                on_step=(lambda: record_cost(steps=1)) if record_cost is not None else None,
                max_summary_requests=max(
                    0, spec.constraints.max_planner_steps_per_round - 1
                ),
                client_over=client_over,
            )
        except PiCompactionError as exc:
            raise PlannerError(f"pi compaction failed: {exc}") from exc

    @staticmethod
    def _retry_with_minimal_context(
        messages: list[Message],
        decision_messages: Callable[..., list[Message]],
        context_recovery: PlannerContextRecovery,
        event_sink: EventSink | None,
        *,
        attempt: int,
        error: PlannerError,
    ) -> bool:
        """Swap the round's state message for its minimal folded form after a model refusal.

        Only what the model reads changes: the same system prompt, the same host briefs and
        correction messages, and the same validation, approval and policy checks apply to the
        answer. Returns False, with `messages` untouched, when the minimal payload cannot be
        built or is not smaller (the refusal then stands). The attempt is recorded either way.
        """
        before = len(messages[1].content) if len(messages) > 1 else 0
        try:
            rebuilt = decision_messages(minimal_context=True)
        except LineageFault:
            raise
        except PlannerError as rebuild_error:
            rebuilt, reason = None, str(rebuild_error)
        else:
            reason = ""
        usable = (
            rebuilt is not None and len(messages) > 1 and messages[1].role == "user"
            and len(rebuilt[1].content) < before
        )
        if event_sink is not None:
            event_sink.emit(
                EventType.GUARD,
                kind="planner_minimal_context_retry",
                scope="planner",
                attempt=attempt,
                error=str(error),
                retrying=usable,
                payload_chars_before=before,
                **(
                    {"payload_chars_after": len(rebuilt[1].content)}
                    if rebuilt is not None else {"rebuild_error": reason}
                ),
            )
        if not usable:
            return False
        assert rebuilt is not None
        messages[1] = rebuilt[1]
        # The compaction state of the refused payload does not describe the new one.
        context_recovery.initial_user = None
        return True

    def _continue_candidate(self, spec: ObjectiveSpec, content: str) -> Any:
        """Repaired data of a rejected continue decision.

        None when the response parses but is not a continue decision (it supersedes any
        earlier candidate, as does an oversized response, whose action cannot be trusted);
        _UNPARSEABLE when it is not strict JSON (the earlier one stays).
        """
        if not isinstance(content, str) or len(content) > spec.constraints.max_plan_chars:
            return None
        try:
            data, _ = load_decision_data(
                content, spec.constraints.max_plan_chars, self._loop_limits, PlannerError,
                context_mode=spec.constraints.context_mode,
            )
        except PlannerError:
            return _UNPARSEABLE
        if isinstance(data, dict) and data.get("action") == PlannerAction.CONTINUE.value:
            return data
        return None

    def _salvage_intents(
        self,
        spec: ObjectiveSpec,
        state: ExplorationState,
        data: Any,
        *,
        round_index: int,
        intent_context: LineageRoundInput | None = None,
        lineage_handoff: LineageHandoff | None = None,
    ) -> IntentSalvage | None:
        """Reduce a rejected continue decision to its independently valid intents.

        Each singleton is validated with the same `intent_context` / `lineage_handoff` and
        with `round_intent_ids` = the string IDs of the whole rejected batch, computed once,
        so a same-round ref in a singleton is `same_round`, not `unknown`.
        """
        if data is None:
            return None
        round_intent_ids = salvage_round_intent_ids(data)

        def validate(content: str) -> object:
            return validate_decision_payload(
                spec,
                content,
                state,
                self._catalog,
                self._loop_limits,
                remaining_intents=None,
                remaining_steps=None,
                remaining_tool_calls=None,
                round_index=round_index,
                planner_steps=0,
                planner_tool_calls=0,
                error_cls=PlannerError,
                snapshot=self.snapshot,
                intent_context=intent_context,
                lineage_handoff=lineage_handoff,
                round_intent_ids=round_intent_ids,
                expected_policy_id=self._lineage_policy_id,
            )

        return salvage_continue_intents(
            data, validate, context_mode=spec.constraints.context_mode
        )

    def revise_permission(
        self,
        request: dict,
        *,
        request_index: int,
        reason_code: str,
        purpose: str,
        record_usage: Callable[[Mapping[str, int]], None] | None = None,
    ) -> dict:
        """One tool-free, bounded revision of one request; host/tool/method are pinned.

        `record_usage`, when given, receives the token usage of the model response."""
        original = urlsplit(request["url"])
        if original.scheme not in {"http", "https"} or not original.hostname or original.username:
            raise PlannerError("permission request has no safe origin to revise")
        safe_request = {
            "tool": request["tool"],
            "method": request["method"],
            "scheme": original.scheme,
            "url": "[masked]",
            "has_query": bool(original.query),
            "has_fragment": bool(original.fragment),
            "max_calls": request["max_calls"],
        }
        messages = [
            Message(
                "system",
                "Revise one permission application after policy denial. Return only JSON "
                "with exactly request_index, operation, and max_calls. The harness keeps "
                "the tool, method, scheme, host, and path fixed; the URL is masked. "
                "Choose operation from the request flags: if has_query or has_fragment is "
                "true, use remove_query, which drops the query and fragment. Keep max_calls "
                "unchanged for reason_code invalid_url or url_scope_rejected; for gate_denied "
                "or request_revision, lower it to the fewest calls the purpose needs. If "
                "both flags are false, use reduce_calls and set max_calls below the current "
                "value (1 when it is already 1). max_calls is an integer from 1 to the "
                "current max_calls. Do not add a task or another request.",
            ),
            Message(
                "user",
                json.dumps(
                    {
                        "reason_code": reason_code,
                        "request_index": request_index,
                        "request": safe_request,
                        "purpose": purpose[:200],
                    },
                    ensure_ascii=False,
                ),
            ),
        ]
        response = complete_phase(self._model, "planner_permission_revision", messages, [])
        if record_usage is not None:
            record_usage(response.usage)
        if (
            response.finish_reason is not FinishReason.STOP
            or response.message.role != "assistant"
            or response.message.tool_calls
        ):
            decision_outcome(self._model, "not_checked", "rejected")
            raise PlannerError("permission revision must be tool-free JSON")
        try:
            data = parse_strict_json(response.message.content, 4096, PlannerError)
        except PlannerError:
            decision_outcome(self._model, "invalid", "rejected")
            raise
        if (
            not isinstance(data, dict)
            or set(data) != {"request_index", "operation", "max_calls"}
            or type(data["request_index"]) is not int
            or data["request_index"] != request_index
            or data["operation"] not in {"remove_query", "reduce_calls"}
            or type(data["max_calls"]) is not int
            or not 1 <= data["max_calls"] <= request["max_calls"]
        ):
            decision_outcome(self._model, "invalid", "rejected")
            raise PlannerError("permission revision changed a protected field")
        revised = dict(request)
        if data["operation"] == "remove_query":
            revised["url"] = urlunsplit((original.scheme, original.netloc, original.path, "", ""))
        revised["max_calls"] = data["max_calls"]
        decision_outcome(self._model, "valid", "accepted")
        return revised

    def finalize(
        self,
        spec: ObjectiveSpec | str,
        state: ExplorationState | None = None,
        *,
        remaining_steps: int | None = None,
        event_sink: EventSink | None = None,
        run_id: str = "",
        intent_context: LineageRoundInput | None = None,
        lineage_handoff: LineageHandoff | None = None,
    ) -> PlannerFinalization:
        """Summarize and assess existing results in one tool-free model call.

        In intent-lineage mode the pair is verified for round `state.round_index + 1` before
        the payload is built; a fault raises `PlannerError("intent lineage context
        unavailable: <fault>")`.
        """
        normalized_spec, normalized_state = self._normalize_inputs(spec, state, run_id=run_id)
        intent_context, lineage_handoff = self._lineage_pair(
            normalized_spec, normalized_state, normalized_state.round_index + 1,
            intent_context, lineage_handoff,
        )
        try:
            messages = build_finalize_messages(
                normalized_spec,
                normalized_state,
                remaining_steps=remaining_steps,
                input_budget=input_token_budget(getattr(self._model, "model_config", None)),
                intent_context=intent_context,
                lineage_handoff=lineage_handoff,
                payload_builder=self._payload_builder,
                expected_policy_id=self._lineage_policy_id,
            )
        except LineageFault as exc:
            raise lineage_unavailable(exc.fault) from exc
        # A truncated synthesis is asked for once more, as one more metered planner step, and
        # only while the run has a step left for it.
        record_cost = getattr(event_sink, "_record_planner_cost", None)
        record_usage = getattr(event_sink, "_record_planner_usage", None)
        extra_steps = 0

        def on_length_retry(finish_reason: FinishReason) -> None:
            nonlocal extra_steps
            extra_steps += 1
            if record_cost is not None:
                record_cost(steps=1)
            if event_sink is not None:
                event_sink.emit(
                    EventType.MODEL_ERROR,
                    phase="planner_finalize_truncated",
                    attempt=extra_steps,
                    error=f"final synthesis did not finish normally: {finish_reason}",
                    retrying=True,
                )

        text = run_finalize_call(
            self._model, messages, normalized_spec.constraints.max_plan_chars, PlannerError,
            length_retries=1 if remaining_steps is None or remaining_steps >= 1 else 0,
            on_length_retry=on_length_retry,
            on_response=(
                None if record_usage is None else lambda response: record_usage(response.usage)
            ),
        )
        try:
            data = parse_strict_json(text, normalized_spec.constraints.max_plan_chars, PlannerError)
        except PlannerError:
            decision_outcome(self._model, "invalid", "rejected")
            raise
        if (
            not isinstance(data, dict)
            or set(data) != {"summary", "objective_outcome"}
            or not isinstance(data["summary"], str)
            or not data["summary"].strip()
            or data["objective_outcome"] not in ("achieved", "incomplete")
        ):
            decision_outcome(self._model, "invalid", "rejected")
            raise PlannerError("final assessment must contain summary and achieved/incomplete")
        decision_outcome(self._model, "valid", "accepted")
        return PlannerFinalization(
            text=data["summary"].strip(),
            planner_steps=1 + extra_steps,
            objective_outcome=ObjectiveOutcome(data["objective_outcome"]),
        )

    def parse_decision(
        self,
        spec: ObjectiveSpec | str,
        content: str,
        state: ExplorationState | None = None,
        *,
        remaining_intents: int | None = None,
        remaining_steps: int | None = None,
        remaining_tool_calls: int | None = None,
        round_index: int | None = None,
        planner_steps: int = 1,
        planner_tool_calls: int = 0,
        repairs_out: list[str] | None = None,
        intent_context: LineageRoundInput | None = None,
        lineage_handoff: LineageHandoff | None = None,
        round_intent_ids: frozenset[str] | None = None,
    ) -> PlannerDecision:
        """Parse and validate a serialized iterative PlannerDecision.

        In intent-lineage mode the pair is verified at entry for `round_index` (default: the
        state's next round); `round_intent_ids` None means the IDs of this payload.
        """
        normalized_spec, normalized_state = self._normalize_inputs(spec, state)
        intent_context, lineage_handoff = self._lineage_pair(
            normalized_spec, normalized_state,
            normalized_state.round_index + 1 if round_index is None else round_index,
            intent_context, lineage_handoff,
        )
        try:
            return self._parse_decision(
                normalized_spec, content, normalized_state,
                remaining_intents=remaining_intents, remaining_steps=remaining_steps,
                remaining_tool_calls=remaining_tool_calls, round_index=round_index,
                planner_steps=planner_steps, planner_tool_calls=planner_tool_calls,
                repairs_out=repairs_out, intent_context=intent_context,
                lineage_handoff=lineage_handoff, round_intent_ids=round_intent_ids,
            )
        except LineageFault as exc:
            raise lineage_unavailable(exc.fault) from exc

    def _parse_decision(
        self,
        normalized_spec: ObjectiveSpec,
        content: str,
        normalized_state: ExplorationState,
        *,
        remaining_intents: int | None,
        remaining_steps: int | None,
        remaining_tool_calls: int | None,
        round_index: int | None,
        planner_steps: int,
        planner_tool_calls: int,
        repairs_out: list[str] | None,
        intent_context: LineageRoundInput | None,
        lineage_handoff: LineageHandoff | None,
        round_intent_ids: frozenset[str] | None,
    ) -> PlannerDecision:
        """`parse_decision` after entry verification; `LineageFault` propagates."""
        decision = validate_decision_payload(
            normalized_spec,
            content,
            normalized_state,
            self._catalog,
            self._loop_limits,
            remaining_intents=remaining_intents,
            remaining_steps=remaining_steps,
            remaining_tool_calls=remaining_tool_calls,
            round_index=round_index,
            planner_steps=planner_steps,
            planner_tool_calls=planner_tool_calls,
            error_cls=PlannerError,
            snapshot=self.snapshot,
            repairs_out=repairs_out,
            intent_context=intent_context,
            lineage_handoff=lineage_handoff,
            round_intent_ids=round_intent_ids,
            expected_policy_id=self._lineage_policy_id,
        )
        # goal_kind=xss_execution only: there an unavailable chain is an XSS review stop.
        # In other runs the engine drops just that intent (without_unavailable_xss_chains) and
        # records it incomplete, so the rest of the decision and the run continue.
        issue = xss_workflow_issue(
            normalized_spec, decision, state=normalized_state,
            available_tools=frozenset(self._catalog.names()),
        )
        if issue is not None:
            _, reason, detail = issue
            raise XssWorkflowPlanError(f"{reason}: {detail}")
        if decision.action is PlannerAction.COMPLETE:
            missing = _missing_selected_scan_profiles(normalized_spec, normalized_state)
            if missing:
                raise PlannerError(
                    "selected scan profiles have no successful category scan tool activity: "
                    + ", ".join(missing)
                )
        return decision

    def validate_decision(
        self,
        spec: ObjectiveSpec | str,
        decision: PlannerDecision,
        state: ExplorationState | None = None,
        *,
        remaining_intents: int | None = None,
        remaining_steps: int | None = None,
        remaining_tool_calls: int | None = None,
        intent_context: LineageRoundInput | None = None,
        lineage_handoff: LineageHandoff | None = None,
    ) -> PlannerDecision:
        """Revalidate a constructed PlannerDecision against catalog, IDs, and budgets.

        In intent-lineage mode the pair is verified at entry for `decision.round_index` and
        forwarded to the parse.
        """
        parsed = self.parse_decision(
            spec,
            decision_to_json(decision),
            state,
            remaining_intents=remaining_intents,
            remaining_steps=remaining_steps,
            remaining_tool_calls=remaining_tool_calls,
            round_index=decision.round_index,
            planner_steps=decision.planner_steps,
            planner_tool_calls=decision.planner_tool_calls,
            intent_context=intent_context,
            lineage_handoff=lineage_handoff,
        )
        # decision_to_json strips harness-stamped tools; restore them by intent id.
        stamped = {item.id: item.tools for item in decision.intents if item.tools}
        if not stamped:
            return parsed
        return replace(parsed, intents=tuple(
            replace(item, tools=stamped[item.id]) if item.id in stamped else item
            for item in parsed.intents
        ))

    @staticmethod
    def _normalize_inputs(
        spec: ObjectiveSpec | str, state: ExplorationState | None, *, run_id: str = ""
    ) -> tuple[ObjectiveSpec, ExplorationState]:
        if isinstance(spec, str):
            try:
                normalized_spec = ObjectiveSpec(spec)
            except ValueError as exc:
                raise PlannerError(str(exc)) from exc
        elif isinstance(spec, ObjectiveSpec):
            normalized_spec = spec
        else:
            raise PlannerError("spec must be an ObjectiveSpec or string")
        normalized_state = state if state is not None else ExplorationState(run_id=run_id or "plan")
        return normalized_spec, normalized_state
