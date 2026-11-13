"""모듈 사이의 경계(인터페이스).

각 모듈은 다른 모듈의 구현이 아니라 이 Protocol에만 의존한다. 구현을 묶는 곳은
`base_harness.app`(조립 루트) 하나뿐이다. 테스트는 Protocol을 만족하는 가짜 객체를 쓴다.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol, runtime_checkable

from base_harness.types import (
    EventType,
    Message,
    ModelResponse,
    PolicyDecision,
    RunResult,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolSpec,
)


@runtime_checkable
class ModelClient(Protocol):
    """LLM 호출. 실패는 `base_harness.errors.ModelError`로 던진다."""

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse: ...


@runtime_checkable
class ToolCatalog(Protocol):
    """등록된 도구의 조회 전용 뷰. Tool Registry가 구현한다."""

    def get(self, name: str) -> ToolSpec | None: ...

    def names(self) -> list[str]: ...

    def schemas(self) -> list[dict[str, Any]]:
        """모델에 광고할 function schema 목록(등록 순서)."""
        ...


@runtime_checkable
class PolicyGuard(Protocol):
    """도구 실행 직전 검사. 인자는 스키마 검증을 통과한 값이다. 예외를 던지지 않는다."""

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision: ...


@runtime_checkable
class ToolExecutor(Protocol):
    """도구 호출 하나를 끝까지 처리한다.

    조회 → 인자 검증 → Policy Guard → 타임아웃 실행 → 출력 크기 제한 순서다.
    어떤 실패도 예외가 아니라 `ToolResult.status`로 돌려준다.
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
