"""모델 응답과 도구 실행을 연결하고 실행 한도를 적용한다."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from base_harness.config import LoopLimits
from base_harness.errors import ModelError
from base_harness.loop.prompts import DEFAULT_SYSTEM_PROMPT
from base_harness.protocols import EventSink, ModelClient, ToolCatalog, ToolExecutor
from base_harness.types import (
    EventType,
    Finding,
    FinishReason,
    Message,
    ModelResponse,
    RunResult,
    StopReason,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolStatus,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class _RunState:
    """한 실행에만 속하는 대화와 누적 집계."""

    run_id: str
    messages: list[Message]
    steps: int = 0
    tool_calls: int = 0
    findings: list[Finding] = field(default_factory=list)
    evidence_ids: set[str] = field(default_factory=set)
    repeats: dict[tuple[str, str], int] = field(default_factory=dict)
    usage: dict[str, int] = field(default_factory=dict)
    model: str = ""
    final_text: str = ""
    error: str = ""
    truncated_count: int = 0


class AgentLoop:
    """주입된 프로토콜로 점검을 실행하고 모든 정상 종료 사유를 기록한다."""

    def __init__(
        self,
        model: ModelClient,
        catalog: ToolCatalog,
        executor: ToolExecutor,
        sink: EventSink,
        limits: LoopLimits,
        *,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._model = model
        self._catalog = catalog
        self._executor = executor
        self._sink = sink
        self._limits = limits
        self._system_prompt = system_prompt
        self._clock = clock

    def run(self, task: str, *, run_id: str | None = None) -> RunResult:
        """모델·도구 실패를 결과에 담고 실행 종료 이벤트를 남긴다."""
        started_at = self._timestamp()
        state = _RunState(
            run_id=run_id if run_id is not None else uuid4().hex,
            messages=[
                Message(role="system", content=self._system_prompt),
                Message(role="user", content=task),
            ],
        )
        self._sink.emit(
            EventType.RUN_START,
            task=task,
            tools=self._catalog.names(),
            limits=asdict(self._limits),
        )
        reason = StopReason.MAX_STEPS
        for step in range(1, self._limits.max_steps + 1):
            state.steps = step
            try:
                response = self._request(state)
            except ModelError as exc:
                state.error = str(exc)
                self._sink.emit(
                    EventType.MODEL_ERROR, step=step, error=state.error, retryable=exc.retryable
                )
                reason = StopReason.MODEL_ERROR
                break
            self._record_response(state, response)
            if response.finish_reason is FinishReason.LENGTH:
                if self._handle_truncation(state, response):
                    reason = StopReason.OUTPUT_TRUNCATED
                    break
                continue
            state.truncated_count = 0
            if not response.message.tool_calls:
                reason = StopReason.COMPLETED
                break
            if self._execute_batch(state, response.message.tool_calls):
                reason = StopReason.MAX_TOOL_CALLS
                break
        return self._finish(state, task, reason, started_at)

    def _timestamp(self) -> str:
        return self._clock().astimezone(UTC).isoformat()

    def _request(self, state: _RunState) -> ModelResponse:
        self._sink.emit(
            EventType.MODEL_REQUEST, step=state.steps, message_count=len(state.messages)
        )
        return self._model.complete(state.messages, self._catalog.schemas())

    def _record_response(self, state: _RunState, response: ModelResponse) -> None:
        message = response.message
        self._sink.emit(
            EventType.MODEL_RESPONSE,
            step=state.steps,
            finish_reason=response.finish_reason,
            content=message.content,
            reasoning=response.reasoning,
            tool_calls=[
                {"id": c.id, "name": c.name, "arguments": c.arguments, "parse_error": c.parse_error}
                for c in message.tool_calls
            ],
            usage=dict(response.usage),
            latency_s=response.latency_s,
            model=response.model,
        )
        state.messages.append(message)
        state.final_text = message.content
        for key, value in response.usage.items():
            state.usage[key] = state.usage.get(key, 0) + value
        if response.model:
            state.model = response.model

    def _handle_truncation(self, state: _RunState, response: ModelResponse) -> bool:
        state.truncated_count += 1
        calls = response.message.tool_calls
        if not calls:
            return True
        for call in calls:
            self._append_result(
                state,
                call,
                self._skipped(
                    call,
                    "Response hit the output limit; re-issue the call with complete arguments.",
                ),
            )
        self._sink.emit(EventType.GUARD, kind="truncated_output", step=state.steps)
        return state.truncated_count > self._limits.max_truncated_retries

    def _execute_batch(self, state: _RunState, calls: tuple[ToolCall, ...]) -> bool:
        budget_exhausted = False
        for call in calls:
            key = (
                call.name,
                json.dumps(call.arguments, sort_keys=True)
                if call.arguments is not None
                else call.raw_arguments,
            )
            count = state.repeats.get(key, 0)
            if state.tool_calls >= self._limits.max_tool_calls:
                budget_exhausted = True
                result = self._skipped(call, "tool call budget exhausted")
                self._sink.emit(EventType.GUARD, kind="max_tool_calls")
            elif count >= self._limits.repeat_call_limit - 1:
                result = self._skipped(
                    call, "You are repeating the same call; change approach or finish."
                )
                self._sink.emit(
                    EventType.GUARD, kind="repeated_call", name=call.name, count=count + 1
                )
            else:
                state.repeats[key] = count + 1
                state.tool_calls += 1
                result = self._execute(state, call)
            self._append_result(state, call, result)
        return budget_exhausted

    def _execute(self, state: _RunState, call: ToolCall) -> ToolResult:
        self._sink.emit(
            EventType.TOOL_CALL,
            step=state.steps,
            call_id=call.id,
            name=call.name,
            arguments=call.arguments,
        )
        context = ToolContext(state.run_id, call.id, evidence_ids=frozenset(state.evidence_ids))
        try:
            result = self._executor.execute(call, context)
        except Exception as exc:
            result = ToolResult(call.id, call.name, ToolStatus.ERROR, str(exc))
        self._sink.emit(
            EventType.TOOL_RESULT,
            step=state.steps,
            call_id=call.id,
            name=call.name,
            status=result.status,
            duration_ms=result.duration_ms,
            truncated=result.truncated,
            content=result.content,
        )
        # 판정 기록 호출 자체는 증거가 아니다. 판정이 다른 판정을 근거로 삼지 못하게 한다.
        if result.status is ToolStatus.OK and not result.findings:
            state.evidence_ids.add(call.id)
        if result.status is ToolStatus.BLOCKED:
            self._sink.emit(
                EventType.POLICY_BLOCK,
                call_id=call.id,
                name=call.name,
                arguments=call.arguments,
                reason=result.content,
            )
        for finding in result.findings:
            state.findings.append(finding)
            self._sink.emit(EventType.FINDING, call_id=call.id, finding=finding)
        return result

    @staticmethod
    def _skipped(call: ToolCall, content: str) -> ToolResult:
        return ToolResult(call.id, call.name, ToolStatus.SKIPPED, content)

    @staticmethod
    def _append_result(state: _RunState, call: ToolCall, result: ToolResult) -> None:
        # 채팅 템플릿이 tool_call id를 모델에 보여주지 않는 모델(Qwen 등)도 증거 id를
        # 인용할 수 있도록, id와 상태를 본문 첫 줄에 적는다.
        header = f"[call_id={call.id} status={result.status.value}]"
        state.messages.append(
            Message(
                role="tool",
                content=f"{header}\n{result.content}",
                tool_call_id=call.id,
                name=call.name,
            )
        )

    def _finish(
        self, state: _RunState, task: str, reason: StopReason, started_at: str
    ) -> RunResult:
        result = RunResult(
            run_id=state.run_id,
            task=task,
            stop_reason=reason,
            final_text=state.final_text,
            findings=tuple(state.findings),
            steps=state.steps,
            tool_calls=state.tool_calls,
            started_at=started_at,
            ended_at=self._timestamp(),
            model=state.model,
            usage=state.usage,
            error=state.error,
        )
        self._sink.emit(
            EventType.RUN_END,
            stop_reason=reason,
            steps=state.steps,
            tool_calls=state.tool_calls,
            findings=len(state.findings),
            error=state.error,
        )
        return result
