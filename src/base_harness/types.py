"""하네스 전 모듈이 공유하는 데이터 계약.

이 파일은 값 객체만 담는다. 동작(I/O, 검증, 실행)은 각 모듈이 소유한다.
필드를 바꾸면 모든 모듈에 영향이 가므로, 추가는 기본값과 함께 하고 삭제·이름 변경은
README의 "계약 변경 절차"를 따른다.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal

Role = Literal["system", "user", "assistant", "tool"]


# --------------------------------------------------------------------------- 메시지


@dataclass(frozen=True, slots=True)
class ToolCall:
    """모델이 요청한 도구 호출 하나.

    `arguments`는 JSON 파싱에 성공한 객체다. 파싱에 실패하면 `None`이고
    `parse_error`에 사유가 들어간다. 원문은 항상 `raw_arguments`에 남긴다.
    """

    id: str
    name: str
    arguments: dict[str, Any] | None
    raw_arguments: str = ""
    parse_error: str | None = None


@dataclass(frozen=True, slots=True)
class Message:
    """대화 기록의 한 항목. OpenAI chat 형식과 1:1로 대응한다."""

    role: Role
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None  # role == "tool" 일 때만
    name: str | None = None  # role == "tool" 일 때 도구 이름


class FinishReason(StrEnum):
    """프로바이더별 종료 사유를 정규화한 값."""

    STOP = "stop"
    TOOL_CALLS = "tool_calls"
    LENGTH = "length"  # 출력 토큰 한도로 잘림. 도구 인자가 불완전할 수 있다.
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class ModelResponse:
    """모델 호출 1회의 결과."""

    message: Message
    finish_reason: FinishReason
    model: str = ""
    latency_s: float = 0.0
    usage: Mapping[str, int] = field(default_factory=dict)  # prompt/completion/total_tokens
    # reasoning_content 를 주는 모델(Qwen 등)용. 기록에만 쓰고 재전송하지 않는다.
    reasoning: str = ""


# --------------------------------------------------------------------------- 판정


class Verdict(StrEnum):
    PASS = "PASS"  # 양호
    FAIL = "FAIL"  # 취약
    REVIEW = "REVIEW"  # 확인 필요(증거 부족 포함)


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """판정 근거가 된 도구 호출을 가리킨다. `call_id`는 이벤트 로그의 tool_call id와 같다.

    `quote`를 주면 그 호출이 남긴 HTTP 트랜잭션의 `field`(JSON Pointer) 값에 실제로 있는
    원문이어야 한다. 검증은 `report_finding` 도구가 한다.
    """

    call_id: str
    note: str = ""
    field: str = ""  # 트랜잭션 레코드 기준 JSON Pointer. 예: /response/body/text
    quote: str = ""


@dataclass(frozen=True, slots=True)
class Finding:
    """점검 항목 하나에 대한 판정."""

    check: str  # 점검 항목 식별자. 예: "sqli", "xss", "bola", "ssrf", "security-headers"
    verdict: Verdict
    title: str
    target: str  # 점검 대상 URL 또는 리소스
    rationale: str  # 판단 근거
    evidence: tuple[EvidenceRef, ...] = ()
    remediation: str = ""
    reason_code: str = ""  # 점검 항목별 사유 코드. 예: SQLI_DIRECT_QUERY_EVIDENCE
    missing_evidence: tuple[str, ...] = ()  # 판정을 확정하기에 부족한 증거
    limitations: tuple[str, ...] = ()  # 적용 범위와 수집 한계
    next_checks: tuple[str, ...] = ()  # 후속 확인


# --------------------------------------------------------------------------- 도구


class ToolStatus(StrEnum):
    OK = "ok"
    ERROR = "error"  # 핸들러가 예외를 던졌거나 실패를 반환
    INVALID_ARGS = "invalid_args"  # JSON 파싱 실패 또는 스키마 위반
    UNKNOWN_TOOL = "unknown_tool"
    BLOCKED = "blocked"  # Policy Guard가 거부
    TIMEOUT = "timeout"
    SKIPPED = "skipped"  # 루프가 실행하지 않음(잘린 응답, 한도 초과 등)


@dataclass(frozen=True, slots=True)
class ToolOutput:
    """핸들러가 문자열 대신 반환할 수 있는 구조화 결과."""

    content: str
    findings: tuple[Finding, ...] = ()
    is_error: bool = False


@dataclass(frozen=True, slots=True)
class ToolContext:
    """핸들러에 전달되는 실행 문맥. 핸들러는 이 값만으로 동작해야 한다."""

    run_id: str
    call_id: str
    evidence_ids: frozenset[str] = frozenset()  # 이번 실행에서 이미 끝난(OK) 도구 호출 id
    timeout_s: float = 30.0


ToolHandler = Callable[[dict[str, Any], ToolContext], "str | ToolOutput"]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """등록 가능한 도구 정의.

    `parameters`는 JSON Schema(object)다. `mutating`은 대상의 상태를 바꾸는 도구
    (POST/PUT/DELETE, 파일 쓰기 등)에 True로 둔다. `url_params` / `path_params`는
    URL·파일 경로를 담는 인자 이름이다. Policy Guard는 이름을 추측하지 않고 이 선언만 본다.
    """

    name: str
    description: str
    parameters: Mapping[str, Any]
    handler: ToolHandler
    mutating: bool = False
    timeout_s: float | None = None  # None 이면 설정의 기본값
    url_params: tuple[str, ...] = ()
    path_params: tuple[str, ...] = ()

    def function_schema(self) -> dict[str, Any]:
        """OpenAI `tools` 배열에 넣는 function schema."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": dict(self.parameters),
            },
        }


@dataclass(frozen=True, slots=True)
class ToolResult:
    """도구 호출 하나의 최종 결과. 실행기는 예외 대신 항상 이 값을 반환한다."""

    call_id: str
    name: str
    status: ToolStatus
    content: str  # 모델에 그대로 전달되는 텍스트
    findings: tuple[Finding, ...] = ()
    duration_ms: int = 0
    truncated: bool = False
    approval_ref: str = ""  # 이 실행을 허용한 승인 기록(상태 변경 도구)

    @property
    def ok(self) -> bool:
        return self.status is ToolStatus.OK


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    rule: str = ""  # 결정을 내린 규칙 이름. 로그에 남는다.
    reason: str = ""  # 차단 시 모델과 로그에 전달할 사유
    approval_ref: str = ""  # 허용 근거가 된 승인 기록

    @classmethod
    def allow(cls, approval_ref: str = "") -> PolicyDecision:
        return cls(allowed=True, approval_ref=approval_ref)

    @classmethod
    def deny(cls, rule: str, reason: str) -> PolicyDecision:
        return cls(allowed=False, rule=rule, reason=reason)


# --------------------------------------------------------------------------- 실행 결과


class StopReason(StrEnum):
    COMPLETED = "completed"  # 모델이 도구 호출 없이 응답
    MAX_STEPS = "max_steps"
    MAX_TOOL_CALLS = "max_tool_calls"
    MODEL_ERROR = "model_error"
    OUTPUT_TRUNCATED = "output_truncated"  # 잘린 응답이 한도를 넘겨 반복됨


@dataclass(frozen=True, slots=True)
class RunResult:
    """Agent Loop 1회 실행의 결과. Reporter의 입력이다."""

    run_id: str
    task: str
    stop_reason: StopReason
    final_text: str
    findings: tuple[Finding, ...]
    steps: int
    tool_calls: int
    started_at: str  # ISO 8601 UTC
    ended_at: str
    model: str = ""
    usage: Mapping[str, int] = field(default_factory=dict)
    error: str = ""
    log_path: str = ""  # 이벤트 로그 파일 경로(있을 때)


# --------------------------------------------------------------------------- 이벤트


class EventType(StrEnum):
    """Logger가 기록하는 이벤트 종류. 값은 로그 파일에 그대로 쓰인다."""

    RUN_START = "run_start"
    MODEL_REQUEST = "model_request"
    MODEL_RESPONSE = "model_response"
    MODEL_ERROR = "model_error"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    POLICY_BLOCK = "policy_block"
    APPROVAL_USED = "approval_used"  # 승인 기록으로 상태 변경 도구가 실행됨
    FINDING = "finding"
    GUARD = "guard"  # 루프 가드 개입(반복 호출, 한도 도달, 잘린 응답, 인젝션 의심)
    RUN_END = "run_end"


@dataclass(frozen=True, slots=True)
class ScanRequest:
    """통합 점검 계획의 한 항목. id는 계획 내에서 유일해야 한다."""

    id: str
    check: str
    target: str
    task: str
