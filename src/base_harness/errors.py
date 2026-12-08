"""하네스 예외 계층.

도구 실행 실패는 예외가 아니라 `ToolResult.status`로 표현한다. 예외는 루프가 계속할 수
없는 경우(모델 호출 실패, 잘못된 설정, 잘못된 등록)에만 쓴다.
"""

from __future__ import annotations

from enum import StrEnum


class HarnessError(Exception):
    """모든 하네스 예외의 기반."""


class ConfigError(HarnessError):
    """설정 값이 없거나 잘못됨. 시작 시점에 던진다."""


class ModelError(HarnessError):
    """모델 호출 실패. `retryable`이 True면 클라이언트가 재시도를 소진한 뒤다."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


class ModelContextLimitError(ModelError):
    """모델 입력이 컨텍스트 창 한도를 초과해 거부됨."""

    code = "context_length_exceeded"

    def __init__(
        self,
        message: str,
        *,
        provider_code: str | None = None,
        pre_send: bool = False,
    ) -> None:
        super().__init__(message, retryable=False)
        self.provider_code = provider_code
        self.pre_send = pre_send


class ModelExchangeCaptureError(HarnessError):
    """The run cannot safely continue after a private audit failure."""

    code = "model_exchange_capture_failed"

    def __init__(self) -> None:
        super().__init__(self.code)


class ToolRegistrationError(HarnessError):
    """도구 정의가 잘못됨(이름 중복, 스키마 오류). 등록 시점에 던진다."""


class PlanningError(ValueError):
    """계획 또는 결정 생성·검증 실패. `PlannerError`의 공유 기반 예외."""


class PlannerError(PlanningError):
    """The planner failed or proposed an invalid plan."""


class PlannerRoundBudgetExhausted(PlannerError):
    """A tool-enabled attempt returned tool calls on its last model step."""

    def __init__(
        self, attempt_limit: int, *, tool_calls: int = 0, message: str | None = None
    ) -> None:
        super().__init__(
            message or "planner exceeded max_planner_steps_per_round without a final decision"
        )
        self.attempt_limit = attempt_limit
        self.steps = attempt_limit
        self.tool_calls = tool_calls


class XssWorkflowPlanError(PlannerError):
    """An XSS verification decision lacks the minimum approved evidence chain."""


class PlannerRefusalError(PlannerError):
    """The planner model explicitly refused (finish_reason refusal); never salvaged."""


class EngineError(HarnessError):
    """반복 탐색 엔진 또는 실행 관리자 오류."""


class _CancellationClosed(EngineError):
    """The run closed cancellation admission and has not finished publishing."""


class RunStateConflict(EngineError):
    """A lifecycle request (pause/resume) is not valid in the run's current state."""


class PermissionRequestDenied(HarnessError):
    """A gate rejection with a public reason code and optional zero-based batch index."""

    def __init__(self, code: str, request_index: int | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.request_index = request_index


class PermissionDenialCode(StrEnum):
    UNSUPPORTED_TOOL = "unsupported_tool"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    UNSUPPORTED_URL_PARAMETERS = "unsupported_url_parameters"
    INVALID_URL = "invalid_url"
    URL_SCOPE_REJECTED = "url_scope_rejected"
    REVIEWER_DECLINED = "reviewer_declined"
    GATE_DENIED = "gate_denied"
    REVIEWER_UNAVAILABLE = "reviewer_unavailable"
    GATE_UNAVAILABLE = "gate_unavailable"
    GATE_ERROR = "gate_error"
    REQUEST_REVISION = "request_revision"


class TrafficStoreUnreadable(HarnessError):
    """Stored traffic could not be opened or decoded for audit."""


class RunStoreUnreadable(HarnessError):
    """The settled run's publication archive could not be read."""


class TrafficError(HarnessError):
    """Base error for durable traffic storage and proxy capture."""


class TrafficSchemaError(TrafficError, ValueError):
    """Raised when the traffic SQLite database schema or version is incompatible."""


class TrafficReadWait(StrEnum):
    SNAPSHOT_UNAVAILABLE = "snapshot_unavailable"
    ROLLBACK_JOURNAL_PRESENT = "rollback_journal_present"

    @property
    def next_action(self) -> str:
        if self is TrafficReadWait.ROLLBACK_JOURNAL_PRESENT:
            return "consult_store_owner"
        return "retry_after_writes_settle"


class TrafficStoreBusy(HarnessError):
    """A stable read-only traffic snapshot is temporarily unavailable."""

    def __init__(
        self, *args: object, reason: TrafficReadWait = TrafficReadWait.SNAPSHOT_UNAVAILABLE
    ) -> None:
        super().__init__(*args)
        self.reason = reason


class RevisionReadError(HarnessError):
    """A public, path-free error encountered while reading an archived report."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(code.replace("_", " "))
        self.status = status
        self.code = code
