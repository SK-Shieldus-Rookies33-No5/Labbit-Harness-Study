"""모듈 사이의 경계(인터페이스).

각 모듈은 다른 모듈의 구현이 아니라 이 Protocol에만 의존한다. 구현을 묶는 곳은
`base_harness.app`(조립 루트) 하나뿐이다. 테스트는 Protocol을 만족하는 가짜 객체를 쓴다.
"""

from __future__ import annotations

import inspect
import re
import ssl
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from base_harness.intent_context import (
    ExclusionState,
    IntentContextStore,
    LineageHandoff,
    LineageRejection,
    LineageRoundInput,
)
from base_harness.requirements import Requirement
from base_harness.retry_requests import RetryLedger
from base_harness.types import (
    EngineRunResult,
    EventType,
    EvidenceSnapshot,
    ExplorationState,
    ExportArtifact,
    ExportFormat,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerDecision,
    PlannerFinalization,
    PolicyDecision,
    RevalidationResult,
    RunResult,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolSpec,
    VulnerabilityRecord,
    WorkerExecutionArtifact,
)

# The composition root's approval check for a host verifier that resolves its own URL:
# (method, URL without query, worker run ID) -> decision. One allowed call spends one approval.
OracleAuthorize = Callable[[str, str, str], PolicyDecision]


@runtime_checkable
class ModelClient(Protocol):
    """LLM 호출. 실패는 `base_harness.errors.ModelError`로 던진다.

    동시 워커 실행에 공유되는 구현은 스레드 안전해야 한다.
    """

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse: ...


@runtime_checkable
class AuditedModelClient(ModelClient, Protocol):
    """Optional model instrumentation supplied by the assembly layer."""

    def complete_phase(
        self,
        phase: str,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse: ...

    def decision_outcome(
        self, validation: str, disposition: str, *, pending: object | None = None
    ) -> object | None: ...


def accepted_model_kwargs(
    fn: Callable[..., Any],
    *,
    tool_choice: str | None = None,
    prompt_cache_key: str | None = None,
) -> dict[str, Any]:
    """Return only non-None optional model kwargs accepted by `fn`."""
    present: dict[str, Any] = {}
    if tool_choice is not None:
        present["tool_choice"] = tool_choice
    if prompt_cache_key is not None:
        present["prompt_cache_key"] = prompt_cache_key
    if not present:
        return {}
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return present
    return {
        name: value
        for name, value in present.items()
        if (param := params.get(name)) is not None
        and param.kind in (inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    }


def model_supports_tool_choice_none(model: Any) -> bool:
    """Whether `model` explicitly opts in to keeping `tools` with `tool_choice="none"`."""
    direct = getattr(model, "supports_tool_choice_none", None)
    if isinstance(direct, bool):
        return direct
    config = getattr(model, "model_config", None)
    return bool(getattr(config, "supports_tool_choice_none", False))


def model_resumes_sessions(model: Any) -> bool:
    """Whether `model` declares that it resumes an append-only session.

    Such a client keeps a provider session per `prompt_cache_key`: a call whose messages
    extend the previous call's messages plus its reply sends only the new messages, and the
    provider reads the rest from its prompt cache. A wrapper forwards the wrapped client's
    answer.
    """
    return getattr(model, "resumes_sessions", None) is True


def model_replays_transcript(model: Any) -> bool:
    """Whether a stateless `model` opts in to being sent the planner's whole conversation.

    Such a client keeps no session: every request carries the full message list, and only a
    provider-side prefix cache can reuse what an earlier request sent. A client declares it
    with `replays_transcript = True` (`ModelConfig.cross_round_delta` for the OpenAI
    Responses client). A wrapper forwards the wrapped client's answer.
    """
    return getattr(model, "replays_transcript", None) is True


def model_replay_rounds(model: Any) -> int | None:
    """How many rounds a transcript-replaying `model` lets extend one snapshot, if it says.

    None when the client names no bound or the value is not a positive integer.
    """
    rounds = getattr(model, "replay_rounds", None)
    return rounds if type(rounds) is int and rounds >= 1 else None


def observe_model_sends(
    model: Any, on_send: Callable[[], None]
) -> AbstractContextManager[object]:
    """A context in which `model` calls `on_send` once per request it actually sends.

    A client that can tell declares `observe_sends(on_send)` returning such a context (the
    OpenAI Responses client: once per HTTP send, retries included, nothing for a request
    refused before it was sent). A wrapper forwards the wrapped client's. A client that
    cannot tell gets a context in which `on_send` is never called: no send is inferred.
    """
    observe = getattr(model, "observe_sends", None)
    return observe(on_send) if callable(observe) else nullcontext()


def model_holds_session(model: Any, prompt_cache_key: str) -> bool:
    """Whether a session-resuming `model` still keeps a session for `prompt_cache_key`.

    False means the next call sends its whole conversation (the session was compacted by the
    provider tool, lost or replaced). A client that cannot tell is taken to hold it.
    """
    holds = getattr(model, "holds_session", None)
    return holds(prompt_cache_key) is not False if callable(holds) else True


def release_model_sessions(model: Any, prompt_cache_key: str) -> None:
    """Have `model` delete the sessions it keeps for `prompt_cache_key`, if it keeps any."""
    release = getattr(model, "release_sessions", None)
    if callable(release):
        release(prompt_cache_key)


def complete_model(
    model: ModelClient,
    messages: Sequence[Message],
    tools: Sequence[dict[str, Any]],
    *,
    tool_choice: str | None = None,
    prompt_cache_key: str | None = None,
) -> ModelResponse:
    kwargs = accepted_model_kwargs(
        model.complete, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
    )
    return model.complete(messages, tools, **kwargs)


def complete_phase(
    model: ModelClient,
    phase: str,
    messages: Sequence[Message],
    tools: Sequence[dict[str, Any]],
    *,
    tool_choice: str | None = None,
    prompt_cache_key: str | None = None,
) -> ModelResponse:
    if isinstance(model, AuditedModelClient):
        kwargs = accepted_model_kwargs(
            model.complete_phase, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )
        return model.complete_phase(phase, messages, tools, **kwargs)
    return complete_model(
        model,
        messages,
        tools,
        tool_choice=tool_choice,
        prompt_cache_key=prompt_cache_key,
    )


def decision_outcome(
    model: ModelClient, validation: str, disposition: str, *, pending: object | None = None
) -> object | None:
    """Record the outcome of the latest planner decision response.

    Returns an opaque handle to the recorded exchange (None when nothing was recorded),
    usable with `await_salvaged_decision`.
    """
    if isinstance(model, AuditedModelClient):
        return model.decision_outcome(validation, disposition, pending=pending)
    return None


def await_salvaged_decision(model: ModelClient, decision: object, source: object | None) -> None:
    """Mark the exchange `source` as salvaged once the engine accepts `decision`.

    `source` is the handle `decision_outcome` returned for the rejected response the
    decision was salvaged from. Models without exchange capture ignore it.
    """
    hook = getattr(model, "await_salvaged_decision", None)
    if source is not None and isinstance(model, AuditedModelClient) and hook is not None:
        hook(decision, source)


class RunModelAudit(Protocol):
    """Run-level audit lifecycle exposed to the engine."""

    @property
    def failed(self) -> bool: ...

    @property
    def keys(self) -> tuple[str, ...]: ...

    def prepare(self) -> None: ...

    def accept_decision(self, decision: PlannerDecision) -> None: ...


@runtime_checkable
class ToolCatalog(Protocol):
    """등록된 도구의 조회 전용 뷰. Tool Registry가 구현한다.

    동시 워커 실행에 공유되는 구현은 읽기 스레드 안전해야 한다.
    """

    def get(self, name: str) -> ToolSpec | None: ...

    def names(self) -> list[str]: ...

    def schemas(self) -> list[dict[str, Any]]:
        """모델에 광고할 function schema 목록(등록 순서)."""
        ...


@runtime_checkable
class HttpProxy(Protocol):
    """HTTP 도구에 프록시 주소와 HTTPS 검사 인증서 신뢰를 제공한다."""

    @property
    def proxy_url(self) -> str: ...

    def client_ssl_context(self) -> ssl.SSLContext: ...


@runtime_checkable
class PolicyGuard(Protocol):
    """도구 실행 직전 검사. 인자는 스키마 검증을 통과한 값이다. 예외를 던지지 않는다.

    동시 워커 실행에 공유되는 구현은 내부 상태를 락으로 보호해야 한다.
    """

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision: ...


@runtime_checkable
class ToolExecutor(Protocol):
    """도구 호출 하나를 끝까지 처리한다.

    조회 → 인자 검증 → Policy Guard → 타임아웃 실행 → 출력 크기 제한 순서다.
    어떤 실패도 예외가 아니라 `ToolResult.status`로 돌려준다.
    동시 워커 실행에 공유되는 구현은 스레드 안전해야 한다.
    """

    def execute(self, call: ToolCall, context: ToolContext) -> ToolResult: ...


@runtime_checkable
class OutputGuard(Protocol):
    """도구 출력에서 프롬프트 인젝션 의심 신호를 찾는다. 예외를 던지지 않는다.

    반환값은 발견한 신호의 이름들이다(없으면 빈 튜플). 출력은 수정하지 않는다. 차단이
    아니라 표시가 목적이며, 실제 권한 통제는 Policy Guard가 한다.
    """

    def inspect(self, tool_name: str, content: str) -> tuple[str, ...]: ...


@runtime_checkable
class EventSink(Protocol):
    """이벤트 기록. 구현은 seq, 시각, run_id를 스스로 붙인다. 예외를 던지지 않는다."""

    def emit(self, event: EventType, **data: Any) -> None: ...


@runtime_checkable
class Reporter(Protocol):
    """실행 결과를 한 가지 형식의 문자열로 만든다."""

    def render(self, result: RunResult) -> str: ...


class BolaRouteSet(Protocol):
    """Route definitions of one BOLA target, injected into the planner by `app`.

    The planner's discovery stages read every target path and route pattern through this
    boundary; no target path lives in a shared module. Route data never selects worker
    tools: each stage's stamped tool tuple stays owned by the planner. The only
    implementation is the BOLA tools' `target_routes.BANK_ROUTES`. A planner without
    one runs no target-specific discovery or list-collection stage.
    """

    @property
    def identity_path(self) -> str: ...

    @property
    def account_list_path(self) -> str: ...

    @property
    def inquiry_list_path(self) -> str: ...

    @property
    def account_object_route(self) -> re.Pattern[str]: ...

    @property
    def account_detail_lead(self) -> re.Pattern[str]: ...

    @property
    def account_transactions_lead(self) -> re.Pattern[str]: ...

    @property
    def inquiry_detail_lead(self) -> re.Pattern[str]: ...

    def identity_url(self, origin: str) -> str: ...

    def account_list_url(self, origin: str) -> str: ...

    def inquiry_list_url(self, origin: str) -> str: ...

    def account_list_grants(self, origin: str) -> dict[str, int]: ...

    def inquiry_list_grants(self, origin: str) -> dict[str, int]: ...

    def inquiry_family_grants(self, origin: str, detail_url: str) -> dict[str, int]: ...


@runtime_checkable
class IntentPlanner(Protocol):
    """탐색 상태와 남은 예산을 바탕으로 다음 라운드 Intent 또는 종료 결정을 내린다.

    `final_review_sweep` (ENH-02) is the engine's `retry_requests.sweep_marker` of a final
    REVIEW sweep round. The engine passes it only in such a round and only to a `decide` that
    takes the keyword, so a planner written before it keeps working without the marker.
    """

    def decide(
        self,
        spec: ObjectiveSpec,
        state: ExplorationState,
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
    ) -> PlannerDecision: ...


@runtime_checkable
class IntentFinalizer(Protocol):
    """Optional planner capability: ONE bounded, tool-free final synthesis call.

    The engine may call this after a limit stop, including max_rounds. It charges one planner
    step for the attempt. The result summarizes existing results and assesses the objective as
    achieved or incomplete. Legacy text-only finalizers default to incomplete.
    """

    def finalize(
        self,
        spec: ObjectiveSpec,
        state: ExplorationState,
        *,
        remaining_steps: int | None = None,
        event_sink: EventSink | None = None,
        run_id: str = "",
        intent_context: LineageRoundInput | None = None,
        lineage_handoff: LineageHandoff | None = None,
    ) -> PlannerFinalization: ...


@runtime_checkable
class LineageHost(Protocol):
    """Host exclusion inputs for intent-lineage mode (RFC v6, section 3.4).

    `exclusion_state` returns a fresh immutable state read under the host's locks: every
    context ID ever registered in the process, the run-secret index epoch and its probe.
    `account_lease_states` returns (canonical origin, alias, state) rows, or None when no auth
    store is bound to this run. Neither returns a credential value or a context ID row.
    """

    def exclusion_state(self, run_id: str) -> ExclusionState: ...

    def account_lease_states(
        self, run_id: str, origins: Sequence[str]
    ) -> tuple[tuple[str, str, str], ...] | None: ...


@runtime_checkable
class PayloadBuilder(Protocol):
    """Seam `payload_builder` (RFC v6, sections 9.2 and 9.3): planner functions of slice A call
    it after the legacy payload is complete and before `payload_out.update`; slice B owns the
    production implementation (section 6). Wave 2 tests use the fake in `tests/lineage_fakes`.

    Both methods are pure functions of their arguments. They verify the pair first
    (`require_round_input`, raising `LineageFault` with the actual fault) and then return a new
    payload: the legacy keys in order, `prior_summaries` replaced in place by the nine lineage
    keys, `executed_intent_ids` and `prior_summaries_guidance` removed (section 6.1).
    `legacy_payload` is never mutated. `open_required_work` maps every still-open entry of
    `spec.required_work` to its listed intent IDs, in spec order (`_required_work_status`).

    `retry_requests` (ENH-01) is the run's `retry_requests.RetryLedger`. The planner passes
    it only once a worker has asked for a retry; the builder then adds the `retry_requests*`
    keys to `lineage_unresolved`. A builder called without it returns the earlier shape.

    `final_review_sweep` (ENH-02) is the engine's `retry_requests.sweep_marker` of a sweep
    round. It is passed to `decide_payload` only in such a round; the builder then adds
    `lineage_unresolved.final_review_sweep`.

    `requirement_tracker` (Iter49) is passed only for a run that declares requirements; an
    active tracker adds the static `requirements` catalog to the prefix and the dynamic
    `requirement_progress` to the end of the payload. A builder called without it (or with an
    inactive tracker) returns the earlier shape.
    """

    def decide_payload(
        self, legacy_payload: Mapping[str, Any], round_input: LineageRoundInput,
        handoff: LineageHandoff, *, expected_run_id: str, round_index: int,
        expected_policy_id: str, open_required_work: Mapping[str, Sequence[str]],
        retry_requests: RetryLedger | None = None,
        final_review_sweep: Mapping[str, Any] | None = None,
        requirement_tracker: RequirementTracker | None = None,
    ) -> dict[str, Any]: ...

    def finalize_payload(
        self, legacy_payload: Mapping[str, Any], round_input: LineageRoundInput,
        handoff: LineageHandoff, *, expected_run_id: str, round_index: int,
        expected_policy_id: str, open_required_work: Mapping[str, Sequence[str]],
        retry_requests: RetryLedger | None = None,
        requirement_tracker: RequirementTracker | None = None,
    ) -> dict[str, Any]: ...


@runtime_checkable
class LineageOps(Protocol):
    """Seam `lineage_ops` (RFC v6, sections 9.2 and 9.3): the engine calls lineage bookkeeping
    only through it; slice D owns the production implementation (`engine/lineage.py`, sections
    5.5 and 5.6). `journal` is the run accumulator's lineage journal (slice D's type).

    - `seal_round`: settle, read one exclusion state, build every unsealed record-bearing entry
      with `round_index <= through_round` under it, append atomically; returns the number
      appended. A second call with unchanged history appends nothing.
    - `issue_round`: read a fresh state, read the account rows for `origins` under it, issue the
      round input and freeze the handoff with the membership derived from the journal itself,
      never from the issued input (a store that disagrees with the journal raises
      `LineageFault(MEMBERSHIP)`).
    - `receive_decision` (G0) and `admit_round` (G1): see section 5.5; neither raises for a ref
      or ID problem, and `admit_round` lets `LineageFault` propagate.
    """

    def seal_round(
        self, store: IntentContextStore, journal: Any, *, through_round: int,
        host: LineageHost, known_secrets: tuple[str, ...], cancelled: bool,
    ) -> int: ...

    def issue_round(
        self, store: IntentContextStore, journal: Any, *, round_index: int, host: LineageHost,
        origins: Sequence[str],
    ) -> tuple[LineageRoundInput, LineageHandoff]: ...

    def receive_decision(
        self, decision: PlannerDecision, *, round_index: int, round_input: LineageRoundInput,
        handoff: LineageHandoff, final_ids: frozenset[str], journal: Any,
    ) -> tuple[PlannerDecision, Any]: ...

    def admit_round(
        self, decision: PlannerDecision, admission: Any, *, context_mode: str,
        expected_run_id: str, round_index: int,
    ) -> tuple[PlannerDecision, tuple[LineageRejection, ...]]: ...


@runtime_checkable
class LedgerProjector(Protocol):
    """Seam for the planner view of the intent ledger (Iter49 Track A).

    `project` returns the bounded planner view of a complete `payload` for `current_round`;
    `pinned_ids` keep their detail, `minimal` folds every card, and `threshold_bytes` /
    `system_bytes` bound the projected size. `recall` restores into `projected_payload` the
    detail of `full_payload` the planner asked for in `round_index`, within `budget_bytes`.
    Neither mutates its arguments.
    """

    def project(
        self, payload: Mapping[str, Any], *, current_round: int,
        pinned_ids: Iterable[str] = (), minimal: bool = False,
        threshold_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]: ...

    def recall(
        self, projected_payload: Mapping[str, Any], full_payload: Mapping[str, Any],
        round_index: int, *, budget_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]: ...


@runtime_checkable
class RequirementTracker(Protocol):
    """Seam for the run requirement catalog `U1..Un` (Iter49 Track B, `base_harness.requirements`).

    `NoopRequirementTracker` (no requirements: inactive, validates nothing, adds no payload
    keys) and `CatalogRequirementTracker` implement it. State derives only from recorded
    decision closures; `restore_from_decisions` rebuilds it from persisted decisions.
    """

    @property
    def active(self) -> bool: ...

    def register_requirements(self, requirements: Sequence[str]) -> tuple[Requirement, ...]: ...

    def catalog(self) -> tuple[Requirement, ...]: ...

    def state(self) -> tuple[dict[str, Any], ...]: ...

    def validate_decision(
        self, decision: PlannerDecision, *,
        completed_intent_ids: Mapping[str, tuple[str, ...]],
        blocked_intent_ids: Mapping[str, tuple[str, ...]] = ...,
        check_intents: bool = True,
    ) -> list[str]: ...

    def closure_errors(
        self, decision: PlannerDecision, *,
        completed_intent_ids: Mapping[str, tuple[str, ...]],
        blocked_intent_ids: Mapping[str, tuple[str, ...]] = ...,
    ) -> list[str]: ...

    def apply_decision(self, decision: PlannerDecision) -> None: ...

    def restore_from_decisions(self, decisions: Sequence[PlannerDecision]) -> None: ...

    def static_payload_view(self) -> list[dict[str, str]]: ...

    def progress_payload_view(self) -> dict[str, dict[str, Any]]: ...


@dataclass(frozen=True, slots=True)
class LineageBundle:
    """The lineage seams one run is assembled with: bookkeeping, payload building, and the
    optional ledger projector (Track A) and requirement tracker (Track B)."""

    ops: LineageOps
    payload_builder: PayloadBuilder
    projector: LedgerProjector | None = None
    requirements: RequirementTracker | None = None


@runtime_checkable
class IntentWorker(Protocol):
    """배정된 단일 Intent를 격리된 워커 루프로 실행한다."""

    def execute_intent(
        self,
        intent: IntentTask,
        *,
        run_id: str,
        round_index: int,
        event_callback: Any = None,
        cancel_check: Any = None,
        required_work_ids: tuple[str, ...] = (),
    ) -> WorkerExecutionArtifact: ...


@runtime_checkable
class VulnerabilityRevalidator(Protocol):
    """기록된 취약점 레코드와 불변 증거 스냅샷을 별도로 재검증하는 확장 경계."""

    def revalidate(
        self, record: VulnerabilityRecord, snapshots: Sequence[EvidenceSnapshot]
    ) -> RevalidationResult: ...


@runtime_checkable
class RunExporter(Protocol):
    """CSV·증거 ZIP 등 추가 내보내기 형식을 제공하는 확장 경계."""

    def supported_formats(self) -> tuple[ExportFormat, ...]: ...

    def export(
        self, result: EngineRunResult, fmt: ExportFormat, out_dir: Any
    ) -> ExportArtifact: ...
