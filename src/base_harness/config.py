"""하네스 설정.

값의 출처는 환경 변수 하나다(`.env` 지원). 기본값은 이 파일에만 둔다. 다른 모듈은
`os.environ`을 직접 읽지 않고 여기서 만든 설정 객체를 주입받는다.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv

from base_harness.errors import ConfigError


@dataclass(frozen=True, slots=True)
class ModelConfig:
    """OpenAI 호환 엔드포인트 설정. LM Studio / vLLM / OpenAI 를 값만 바꿔 쓴다."""

    base_url: str = "http://localhost:1234/v1"
    model: str = "qwen/qwen3.8-27b"
    api_key: str = "lm-studio"
    timeout_s: float = 600.0
    temperature: float = 0.0
    max_tokens: int = 2048
    reasoning_effort: str = "none"  # 빈 문자열이면 요청에 넣지 않는다
    max_retries: int = 2  # 일시적 오류(연결, 429, 5xx) 재시도 횟수


@dataclass(frozen=True, slots=True)
class LoopLimits:
    """Agent Loop 반복 제어."""

    max_steps: int = 12  # 모델 호출 횟수 상한
    max_tool_calls: int = 30  # 실행 전체의 도구 호출 상한
    repeat_call_limit: int = 3  # 같은 (도구, 인자) 호출을 이 횟수째부터 실행하지 않는다
    max_truncated_retries: int = 2  # 잘린 응답(finish_reason=length) 연속 허용 횟수
    # 0이면 비활성화. 단일 판정 실행은 1로 두어 Finding 기록 뒤의 과잉 호출을 막는다.
    stop_after_findings: int = 0


@dataclass(frozen=True, slots=True)
class ToolLimits:
    """Tool Executor 실행 제한."""

    timeout_s: float = 30.0
    max_output_chars: int = 20_000  # 모델에 전달하는 도구 출력 상한
    max_response_bytes: int = 1_000_000  # HTTP 응답 본문 수신 상한(초과분은 버리고 잘림 표시)


@dataclass(frozen=True, slots=True)
class Approval:
    """상태 변경 요청 하나에 대한 명시적 허용 기록.

    도구·메서드·URL이 모두 일치하는 호출만 허용한다. 범위를 넓히는 와일드카드는 없다.
    `max_calls`는 실제 실행 횟수 예산이고, `expires_at`(ISO 8601)이 지나면 무효다.
    """

    approval_ref: str
    tool: str
    method: str  # 대문자 HTTP 메서드
    url: str  # 쿼리를 제외한 scheme://host[:port]/path 가 정확히 일치해야 한다
    max_calls: int = 1
    expires_at: str = ""  # 빈 문자열이면 만료 없음
    note: str = ""  # 승인자, 복구·중복 방지 방법 등


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Policy Guard 허용 범위. 비어 있으면 해당 종류의 접근을 전부 거부한다."""

    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")  # "host" 또는 "host:port"
    allowed_paths: tuple[str, ...] = ()  # 읽기를 허용할 디렉터리(절대 경로로 해석)
    approvals: tuple[Approval, ...] = ()  # 상태 변경 도구는 일치하는 기록이 있을 때만 실행


@dataclass(frozen=True, slots=True)
class HarnessConfig:
    model: ModelConfig = field(default_factory=ModelConfig)
    loop: LoopLimits = field(default_factory=LoopLimits)
    tools: ToolLimits = field(default_factory=ToolLimits)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    log_dir: Path = Path("runs")

    @classmethod
    def from_env(
        cls, env: Mapping[str, str] | None = None, *, dotenv_path: Path | None = None
    ) -> HarnessConfig:
        """환경 변수에서 설정을 만든다. `env`를 주면 그 매핑만 읽는다(테스트용)."""
        if env is None:
            load_dotenv(dotenv_path)  # 이미 설정된 환경 변수가 우선한다
            env = os.environ
        d_model, d_loop, d_tools, d_policy = (
            ModelConfig(),
            LoopLimits(),
            ToolLimits(),
            PolicyConfig(),
        )
        return cls(
            model=ModelConfig(
                base_url=env.get("LLM_BASE_URL", d_model.base_url),
                model=env.get("LLM_MODEL", d_model.model),
                api_key=env.get("LLM_API_KEY", d_model.api_key),
                timeout_s=_float(env, "LLM_TIMEOUT", d_model.timeout_s),
                temperature=_float(env, "LLM_TEMPERATURE", d_model.temperature, minimum=0.0),
                max_tokens=_int(env, "LLM_MAX_TOKENS", d_model.max_tokens),
                reasoning_effort=env.get("LLM_REASONING_EFFORT", d_model.reasoning_effort),
                max_retries=_int(env, "LLM_MAX_RETRIES", d_model.max_retries, minimum=0),
            ),
            loop=LoopLimits(
                max_steps=_int(env, "HARNESS_MAX_STEPS", d_loop.max_steps),
                max_tool_calls=_int(env, "HARNESS_MAX_TOOL_CALLS", d_loop.max_tool_calls),
                repeat_call_limit=_int(env, "HARNESS_REPEAT_CALL_LIMIT", d_loop.repeat_call_limit),
                max_truncated_retries=_int(
                    env, "HARNESS_MAX_TRUNCATED_RETRIES", d_loop.max_truncated_retries, minimum=0
                ),
                stop_after_findings=_int(
                    env, "HARNESS_STOP_AFTER_FINDINGS", d_loop.stop_after_findings, minimum=0
                ),
            ),
            tools=ToolLimits(
                timeout_s=_float(env, "HARNESS_TOOL_TIMEOUT", d_tools.timeout_s),
                max_output_chars=_int(
                    env, "HARNESS_MAX_TOOL_OUTPUT_CHARS", d_tools.max_output_chars
                ),
                max_response_bytes=_int(
                    env, "HARNESS_MAX_RESPONSE_BYTES", d_tools.max_response_bytes
                ),
            ),
            policy=PolicyConfig(
                allowed_hosts=_csv(env, "HARNESS_ALLOWED_HOSTS", d_policy.allowed_hosts),
                allowed_paths=_csv(env, "HARNESS_ALLOWED_PATHS", d_policy.allowed_paths),
                approvals=_approvals(env.get("HARNESS_APPROVALS_FILE", "")),
            ),
            log_dir=Path(env.get("HARNESS_LOG_DIR", "runs")),
        )


def _int(env: Mapping[str, str], key: str, default: int, *, minimum: int = 1) -> int:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{key} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ConfigError(f"{key} must be >= {minimum}, got {value}")
    return value


def _float(
    env: Mapping[str, str], key: str, default: float, *, minimum: float | None = None
) -> float:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{key} must be a number, got {raw!r}") from exc
    if minimum is None:
        if value <= 0:
            raise ConfigError(f"{key} must be > 0, got {value}")
    elif value < minimum:
        raise ConfigError(f"{key} must be >= {minimum}, got {value}")
    return value


def _csv(env: Mapping[str, str], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = env.get(key)
    if raw is None:
        return default
    return tuple(part.strip() for part in raw.split(",") if part.strip())


_APPROVAL_REQUIRED = ("approval_ref", "tool", "method", "url")
_APPROVAL_OPTIONAL = ("max_calls", "expires_at", "note")


def _approvals(path: str) -> tuple[Approval, ...]:
    """승인 기록 파일(JSON 배열)을 읽는다. 형식 오류는 시작 시점에 실패한다."""
    if not path:
        return ()
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"HARNESS_APPROVALS_FILE {path!r} cannot be read: {exc}") from exc
    if not isinstance(raw, list):
        raise ConfigError("HARNESS_APPROVALS_FILE must contain a JSON array")
    return tuple(_approval(item, index) for index, item in enumerate(raw))


def _approval(item: object, index: int) -> Approval:
    where = f"approval #{index}"
    if not isinstance(item, dict):
        raise ConfigError(f"{where} must be an object")
    unknown = set(item) - set(_APPROVAL_REQUIRED) - set(_APPROVAL_OPTIONAL)
    missing = [key for key in _APPROVAL_REQUIRED if not isinstance(item.get(key), str)]
    if unknown or missing:
        raise ConfigError(f"{where}: missing {missing}, unknown {sorted(unknown)}")
    max_calls = item.get("max_calls", 1)
    if not isinstance(max_calls, int) or isinstance(max_calls, bool) or max_calls < 1:
        raise ConfigError(f"{where}: max_calls must be an integer >= 1")
    expires_at = item.get("expires_at", "")
    if expires_at:
        try:
            parsed = datetime.fromisoformat(expires_at)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{where}: expires_at must be ISO 8601") from exc
        if parsed.tzinfo is None:
            raise ConfigError(f"{where}: expires_at must include a UTC offset")
    return Approval(
        approval_ref=item["approval_ref"],
        tool=item["tool"],
        method=item["method"].upper(),
        url=item["url"],
        max_calls=max_calls,
        expires_at=expires_at,
        note=str(item.get("note", "")),
    )
