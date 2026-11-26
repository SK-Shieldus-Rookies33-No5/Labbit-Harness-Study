"""Validate a complete independent-task plan before any execution."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, replace
from urllib.parse import urlsplit, urlunsplit

from jsonschema import Draft202012Validator

from base_harness.config import LoopLimits
from base_harness.deadline import DeadlineExceeded
from base_harness.errors import ModelError, PlannerError, XssWorkflowPlanError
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
    PlannerDecision,
    PlannerFinalization,
)
from base_harness.worker_profiles import CapabilitySnapshot, load_snapshot, planner_profile_field
from base_harness.xss_workflow import (
    preserve_xss_observed_link_query,
    preserve_xss_seed_query,
    xss_completion_issue,
    xss_workflow_issue,
)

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
    ) -> None:
        self._model = model
        self.snapshot = snapshot if snapshot is not None else load_snapshot()
        self._catalog = catalog
        self._limits = limits if limits is not None else PlannerLimits()
        loop_limits = loop_limits if loop_limits is not None else LoopLimits()
        self._loop_limits = loop_limits
        for name, minimum in (("max_steps", 1), ("max_tool_calls", 0)):
            value = getattr(loop_limits, name)
            if type(value) is not int or value < minimum:
                raise ValueError(f"loop {name} must be an integer >= {minimum}")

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
                            "Use new intent IDs that do not appear in prior_decisions or "
                            "executed_intent_ids; preserve the objective and scope.",
                        ),
                    )
                )
            else:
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
        decision = preserve_xss_seed_query(normalized_spec, decision)
        decision = preserve_xss_observed_link_query(
            normalized_spec, normalized_state, decision
        )
        completion_issue = xss_completion_issue(
            normalized_spec,
            normalized_state,
            decision,
            remaining_intents=remaining_intents,
            remaining_steps=remaining_steps,
            remaining_tool_calls=remaining_tool_calls,
        )
        if completion_issue is not None:
            raise XssWorkflowPlanError(f"xss_goal_unchecked_candidates: {completion_issue}")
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
