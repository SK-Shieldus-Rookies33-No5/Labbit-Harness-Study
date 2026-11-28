"""Validate a complete independent-task plan before any execution."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from jsonschema import Draft202012Validator

from base_harness.bola_coverage import (
    candidate_attempts,
    get_read_investigated,
    observed_get_source_ready,
)
from base_harness.config import LoopLimits
from base_harness.deadline import DeadlineExceeded
from base_harness.errors import (
    ModelError,
    PlannerError,
    PlannerRoundBudgetExhausted,
    XssWorkflowPlanError,
)
from base_harness.prompts import load_prompt
from base_harness.protocols import (
    EventSink,
    ModelClient,
    ToolCatalog,
    ToolExecutor,
    complete_phase,
    decision_outcome,
)
from base_harness.types import (
    EventType,
    ExplorationState,
    FinishReason,
    Message,
    ObjectiveOutcome,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    PlannerFinalization,
)
from base_harness.worker_profiles import CapabilitySnapshot, load_snapshot, planner_profile_field
from base_harness.xss_workflow import xss_workflow_issue

from .iterative import (
    build_decision_messages,
    build_finalize_messages,
    compute_budgets,
    decision_to_json,
    parse_strict_json,
    run_finalize_call,
    run_planner_conversation,
    validate_decision_payload,
)

_MAX_DECISION_ATTEMPTS = 3


def _unfinished_selected_get(state: ExplorationState, budgets: tuple[int, int, int, int]):
    """Find one selected read lead eligible for a single case-specific continuation."""
    intents, steps, calls, round_intents = budgets
    if min(intents, round_intents) < 1 or steps < 8 or calls < 8:
        return None
    attempted = candidate_attempts(state)
    summaries = {summary.intent_id: summary for summary in state.summaries}
    for candidate in state.bola_candidates:
        if (not observed_get_source_ready(candidate)
                or candidate.candidate_id in attempted
                or get_read_investigated(candidate, state)):
            continue
        selected = [
            summaries[intent.id]
            for decision in state.decisions for intent in decision.intents
            if intent.bola_candidate_id == candidate.candidate_id and intent.id in summaries
        ]
        if not selected:
            continue
        if any(summary.bola_read_verifications for summary in selected):
            continue  # a verifier already ran; its result, including REVIEW, is the evidence
        if any(
            activity.tool_name in {"http_request", "http_send"}
            for summary in selected for activity in summary.tool_activities
        ):
            return candidate
    return None


def _account_read_candidate(candidate: Any) -> bool:
    """Only account-scoped observed requests can use account list receipts."""
    return bool(
        observed_get_source_ready(candidate)
        and re.fullmatch(r"/api/accounts/\{object\}(?:/[^{}]*)?",
                         urlsplit(candidate.url).path) is not None
    )


def _selected_get_issue(
    decision: PlannerDecision, candidate, observed_urls: set[str],
    receipt_urls: tuple[str, str] | None = None,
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
    required = {"http_request", "auth_context_handoff", "bola_verify_case"}
    matching = [intent for intent in decision.intents
                if intent.bola_candidate_id == candidate.candidate_id]
    if len(matching) != 1:
        return "continue must select the exact pending GET candidate once"
    intent = matching[0]
    if decision.intents[0].id != intent.id:
        return "selected GET intent must be first so aggregate budget fitting cannot drop it"
    if intent.profile_id != "bola_idor" or not required.issubset(intent.tools):
        return "selected GET intent needs bola_idor and required read tools"
    if "http_send" in intent.tools:
        return "selected GET intent cannot include http_send"
    if intent.max_steps < 8 or intent.max_tool_calls < 8:
        return (
            "selected GET intent needs enough steps and calls for two contexts, "
            "normal lists, three GETs, and verifier"
        )
    if receipt_urls is not None and len(decision.permission_requests) != 2:
        return "selected GET case needs only the two derived exact URL grants"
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


def _list_collection_issue(decision: PlannerDecision, candidate) -> str:
    """The first selected worker may collect only exact identity and list GETs."""
    matching = [intent for intent in decision.intents
                if intent.bola_candidate_id == candidate.candidate_id]
    if len(matching) != 1 or decision.action is not PlannerAction.CONTINUE:
        return "selected GET needs one account-list collection intent"
    intent = matching[0]
    required = {"http_request", "auth_context_handoff", "bola_pin_account_list"}
    if (decision.intents[0].id != intent.id or intent.profile_id != "bola_idor"
        or not required.issubset(intent.tools) or "http_send" in intent.tools
        or intent.max_steps < 8 or intent.max_tool_calls < 8):
        return "selected GET list collection needs bounded bola_idor and pin tools"
    origin = urlsplit(candidate.url)
    root = f"{origin.scheme}://{origin.netloc}"
    expected = {root + "/api/accounts": 2, root + "/api/users/me": 2}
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
        return "selected GET list collection needs exact /api/accounts and /api/users/me GET grants"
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
        operator_family_role_provider: Callable[[str, str], tuple[str, str] | None] | None = None,
    ) -> None:
        self._model = model
        self.snapshot = snapshot if snapshot is not None else load_snapshot()
        self._catalog = catalog
        self._limits = limits if limits is not None else PlannerLimits()
        loop_limits = loop_limits if loop_limits is not None else LoopLimits()
        self._loop_limits = loop_limits
        self._bola_list_registry = bola_list_registry
        self._bola_family_registry = bola_family_registry
        self._operator_family_role_provider = operator_family_role_provider
        self.pending_read_case: dict[str, Any] | None = None
        self.pending_family_read_case: dict[str, Any] | None = None
        for name, minimum in (("max_steps", 1), ("max_tool_calls", 0)):
            value = getattr(loop_limits, name)
            if type(value) is not int or value < minimum:
                raise ValueError(f"loop {name} must be an integer >= {minimum}")

    def _ready_family_case(self, run_id: str, candidate: Any) -> dict[str, Any] | None:
        """Read only reviewed source, explicit roles and a fresh A/B receipt pair."""
        registry = self._bola_family_registry
        provider = self._operator_family_role_provider
        if registry is None or provider is None or not observed_get_source_ready(candidate):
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
            if task.tools and self.snapshot.profiles[task.profile_id].allowed_tools == ():
                raise PlannerError("profile requires tools=[]")
            if any(type(v) is not int for v in (task.max_steps, task.max_tool_calls)):
                raise PlannerError("task budgets must be integers")
            if any(self._catalog.get(name) is None for name in task.tools):
                raise PlannerError(f"unknown tool in task {task.id}")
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
    ) -> PlannerDecision:
        """Plan one iterative round from objective, state, and remaining budgets."""
        normalized_spec, normalized_state = self._normalize_inputs(spec, state, run_id=run_id)
        if any(n.startswith("text_") for n in normalized_spec.constraints.planner_tools):
            raise PlannerError("planner_tools cannot select private supplied-text tools")
        round_index = normalized_state.round_index + 1
        budgets = compute_budgets(
            normalized_spec,
            normalized_state,
            remaining_intents,
            remaining_steps,
            remaining_tool_calls,
        )
        messages = build_decision_messages(
            normalized_spec,
            normalized_state,
            self._catalog,
            self._loop_limits,
            round_index,
            budgets,
            snapshot=self.snapshot,
        )
        planner_steps = 0
        planner_tool_calls = 0
        previous_error: PlannerError | None = None
        pending_get = _unfinished_selected_get(normalized_state, budgets)
        self.pending_read_case = None
        self.pending_family_read_case = None
        attempted_bola = candidate_attempts(normalized_state)
        completed_intents = {summary.intent_id for summary in normalized_state.summaries}
        family_candidate = None
        family_receipt_case = None
        if min(budgets[0], budgets[3]) >= 1 and budgets[1] >= 8 and budgets[2] >= 8:
            for candidate in normalized_state.bola_candidates:
                if (candidate.candidate_id in attempted_bola
                        or get_read_investigated(candidate, normalized_state)
                        or not observed_get_source_ready(candidate)
                        or _account_read_candidate(candidate)):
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
                messages.append(Message(
                    "user", f"Selected GET candidate {pending_get.candidate_id} at "
                    f"{pending_get.url} has no complete pinned owner/requester account-list "
                    "receipt pair. " + (
                        "Collect and pin exact identity and account lists in one bounded "
                        "worker before the case round."
                        if list_collection_needed else
                        "A bounded collection was already attempted; give a specific "
                        "terminal REVIEW blocker."
                    )
                ))
            else:
                messages.append(Message(
                    "user", f"Selected GET candidate {pending_get.candidate_id} has pinned "
                    f"list receipts {receipt_case['owner_receipt_id']} and "
                    f"{receipt_case['requester_receipt_id']}. Exact derived owner URL: "
                    f"{receipt_case['owner_url']}; requester URL: "
                    f"{receipt_case['requester_url']}. Request only owner GET twice and "
                    "requester GET once. Acquire both account contexts and collect the "
                    "owner, own, cross sequence in one worker, then bola_verify_case."
                ))
        if family_candidate is not None and family_receipt_case is not None:
            messages.append(Message(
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
        observed_http_urls = {
            activity.target
            for summary in normalized_state.summaries
            for activity in summary.tool_activities
            if activity.tool_name in {"http_request", "http_send"}
            and activity.status.value == "ok" and activity.target
            and activity.call_id in summary.transaction_ids
        }
        for attempt in range(1, _MAX_DECISION_ATTEMPTS + 1):
            steps_left = normalized_spec.constraints.max_planner_steps_per_round - planner_steps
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
            try:
                content, steps, calls = run_planner_conversation(
                    self._model,
                    self._catalog,
                    attempt_spec,
                    messages,
                    executor=executor,
                    event_sink=event_sink,
                    run_id=normalized_state.run_id,
                    error_cls=PlannerError,
                )
            except PlannerError as exc:
                if isinstance(exc, PlannerRoundBudgetExhausted):
                    exc.steps += planner_steps
                    exc.tool_calls += planner_tool_calls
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
                raise error_type(f"{previous_error}; retry failed: {exc}") from exc
            planner_steps += steps
            planner_tool_calls += calls
            try:
                decision = self.parse_decision(
                    normalized_spec,
                    content,
                    normalized_state,
                    remaining_intents=remaining_intents,
                    remaining_steps=remaining_steps,
                    remaining_tool_calls=remaining_tool_calls,
                    round_index=round_index,
                    planner_steps=planner_steps,
                    planner_tool_calls=planner_tool_calls,
                )
            except PlannerError as exc:
                decision_outcome(self._model, "invalid", "rejected")
                can_retry = attempt < _MAX_DECISION_ATTEMPTS and (
                    planner_steps < normalized_spec.constraints.max_planner_steps_per_round
                )
                if event_sink is not None:
                    event_sink.emit(
                        EventType.MODEL_ERROR,
                        phase="planner_decision_validation",
                        attempt=attempt,
                        error=str(exc),
                        retrying=can_retry,
                        planner_steps=planner_steps,
                        planner_tool_calls=planner_tool_calls,
                    )
                if not can_retry:
                    raise
                previous_error = exc
                messages.extend(
                    (
                        Message("assistant", content),
                        Message(
                            "user",
                            "The previous planner decision was rejected: "
                            f"{exc}. Return a corrected JSON decision for this same round. "
                            "Return exactly one complete JSON object with no markdown, "
                            "second value, or trailing characters after its closing brace. "
                            "Use new intent IDs that do not appear in prior_decisions or "
                            "executed_intent_ids; preserve the objective and scope.",
                        ),
                    )
                )
            else:
                initial_get = next((candidate for candidate in normalized_state.bola_candidates
                    if _account_read_candidate(candidate) and any(
                        intent.bola_candidate_id == candidate.candidate_id
                        for intent in decision.intents)
                    and not any(intent.bola_candidate_id == candidate.candidate_id
                                for prior in normalized_state.decisions for intent in prior.intents)
                ), None) if self._bola_list_registry is not None else None
                issue = ""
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
                        issue = _list_collection_issue(decision, pending_get)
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
                    issue = _list_collection_issue(decision, initial_get)
                js_selected = next((candidate for candidate in normalized_state.bola_candidates
                    if candidate.source_kind == "javascript" and any(
                        intent.bola_candidate_id == candidate.candidate_id
                        for intent in decision.intents
                    )), None)
                if js_selected is not None:
                    issue = "JavaScript route is a lead without a saved normal request"
                unready_family = next((candidate for candidate in normalized_state.bola_candidates
                    if candidate.method == "GET"
                    and not _account_read_candidate(candidate)
                    and candidate != family_candidate
                    and any(intent.bola_candidate_id == candidate.candidate_id
                            for intent in decision.intents)
                ), None)
                if unready_family is not None:
                    issue = "GET candidate lacks a reviewed family source and exact A/B receipts"
                if issue:
                    blocked_candidate = (
                        family_candidate or pending_get or initial_get or js_selected
                        or unready_family
                    )
                    decision_outcome(self._model, "valid", "rejected")
                    if (
                        attempt < _MAX_DECISION_ATTEMPTS
                        and planner_steps < normalized_spec.constraints.max_planner_steps_per_round
                    ):
                        messages.extend((
                            Message("assistant", content),
                            Message("user", (
                                f"The selected GET case {blocked_candidate.candidate_id} "
                                f"at exact route {blocked_candidate.url} remains "
                                f"unassessed: {issue}. "
                                "Return one intent bound to this candidate with profile_id="
                                "bola_idor and exact narrow GET permissions. For initial "
                                "collection, use http_request, auth_context_handoff and "
                                "bola_pin_account_list on exact /api/accounts and /api/users/me. "
                                "For a case, use the pinned receipt URLs, owner baseline, "
                                "requester own baseline, cross GET and bola_verify_case. "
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
                                 f"{blocked_candidate.url}: "
                                 "missing candidate-specific owner/requester baselines, "
                                 "cross GET, and bola_verify_case evidence"),
                        proposed_outcome="incomplete",
                    )
                elif (family_candidate is not None and family_receipt_case is not None
                      and decision.action is PlannerAction.CONTINUE):
                    decision = _bind_get_case(decision, family_candidate)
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
                elif pending_get and decision.action is PlannerAction.CONTINUE and receipt_case:
                    decision = _bind_get_case(decision, pending_get)
                    decision = replace(decision, intents=tuple(
                            replace(intent, instructions=(
                                intent.instructions + "\nPinned list receipts: "
                                f"owner={receipt_case['owner_receipt_id']} "
                                f"({receipt_case['owner_account_id']}), "
                                f"requester={receipt_case['requester_receipt_id']} "
                                f"({receipt_case['requester_account_id']}). "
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
                elif (initial_get is not None or
                      (pending_get is not None and list_collection_needed)) and \
                        decision.action is PlannerAction.CONTINUE:
                    collection_candidate = initial_get or pending_get
                    decision = replace(decision, intents=tuple(
                        replace(intent, instructions=(
                            intent.instructions + "\nSelected GET BOLA candidate "
                            f"{collection_candidate.candidate_id}; exact route "
                            f"{collection_candidate.url}. "
                            "Collect exact GET /api/users/me and "
                            "GET /api/accounts under each of the two separately acquired "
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
                elif pending_get is not None and decision.action is not PlannerAction.CONTINUE:
                    decision = replace(decision, proposed_outcome="incomplete")
                if event_sink is None:
                    decision_outcome(self._model, "valid", "accepted")
                else:
                    decision_outcome(self._model, "valid", "validated", pending=decision)
                return decision
        raise PlannerError("planner step budget exhausted before a valid decision")

    def revise_permission(
        self,
        request: dict,
        *,
        request_index: int,
        reason_code: str,
        purpose: str,
    ) -> dict:
        """One tool-free, bounded revision of one request; host/tool/method are pinned."""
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
                "Revise one permission application after policy denial. "
                "Return only JSON with request_index, operation, max_calls. Operation is "
                "remove_query or reduce_calls. Preserve the tool, method, host, scheme "
                "and path. Do not add a task. Lower the call limit if useful. URL is masked.",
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
    ) -> PlannerFinalization:
        """Summarize and assess existing results in one tool-free model call."""
        normalized_spec, normalized_state = self._normalize_inputs(spec, state, run_id=run_id)
        messages = build_finalize_messages(
            normalized_spec, normalized_state, remaining_steps=remaining_steps
        )
        text = run_finalize_call(
            self._model, messages, normalized_spec.constraints.max_plan_chars, PlannerError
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
    ) -> PlannerDecision:
        """Parse and validate a serialized iterative PlannerDecision."""
        normalized_spec, normalized_state = self._normalize_inputs(spec, state)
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
        )
        issue = xss_workflow_issue(normalized_spec, decision)
        if issue is not None:
            _, reason, detail = issue
            raise XssWorkflowPlanError(f"{reason}: {detail}")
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
    ) -> PlannerDecision:
        """Revalidate a constructed PlannerDecision against catalog, IDs, and budgets."""
        return self.parse_decision(
            spec,
            decision_to_json(decision),
            state,
            remaining_intents=remaining_intents,
            remaining_steps=remaining_steps,
            remaining_tool_calls=remaining_tool_calls,
            round_index=decision.round_index,
            planner_steps=decision.planner_steps,
            planner_tool_calls=decision.planner_tool_calls,
        )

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
