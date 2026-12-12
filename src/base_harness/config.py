"""하네스 설정.

모델 설정은 strict provider-1 JSON에서만 읽는다. 환경 변수(`.env` 지원)는 비밀값,
HARNESS_*·LABBIT_XSS_FIRE_* 설정, provider 선택자(`LLM_PROVIDER_FILE`,
역할별 `LLM_PLANNER_PROVIDER_FILE` /
`LLM_WORKER_PROVIDER_FILE`)만 제공한다. 기본값은 이 파일에만 둔다.
다른 모듈은 `os.environ`을 직접 읽지 않고 여기서 만든 설정 객체를 주입받는다.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal
from urllib.parse import unquote, urlsplit

from dotenv import load_dotenv

from base_harness.errors import ConfigError
from base_harness.types import REVIEW_PROFILE_ID, WORKER_PROFILE_ID_RE

if TYPE_CHECKING:
    # Type only: `base_harness.policy` imports this module.
    from base_harness.policy.write_policy import WritePolicy

logger = logging.getLogger(__name__)

_CREDENTIAL_ID_RE = re.compile(r"[A-Z][A-Z0-9_]*")
_CREDENTIAL_RESERVED_SUFFIXES = ("_USER", "_ORIGIN")
_MIN_CREDENTIAL_PASSWORD_LEN = 8
_WEAK_OVERMASK_PASSWORD_RE = re.compile(r"[a-z0-9]{1,11}\Z")


@dataclass(frozen=True, slots=True)
class CredentialReference:
    """Operator-configured login credential bound to a user_id and optional origin."""

    credential_id: str
    user_id: str = field(repr=False)
    password: str = field(repr=False)
    origin: str | None = None


def normalize_origin_from_url(url: str, *, require_origin_only: bool = False) -> str | None:
    """Normalize an HTTP(S) URL or origin to lowercase scheme://host[:port] without default port."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if (
        scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    if require_origin_only and (parsed.query or parsed.fragment or parsed.path not in {"", "/"}):
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    host = parsed.hostname.lower()
    host_fmt = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_fmt}:{port}" if port is not None else f"{scheme}://{host_fmt}"


def _normalize_credential_origin(raw_origin: str) -> str | None:
    return normalize_origin_from_url(raw_origin, require_origin_only=True)


def read_experiment_env(name: str) -> str | None:
    """Resolve a named environment value when materializing an experiment."""
    return os.environ.get(name)


def read_e2e_secret(name: str) -> str | None:
    """Read a validated E2E field secret at the configuration boundary."""
    return os.environ.get(name)


def read_xss_fire_db_path() -> str:
    """Read the collector, worker, and UI shared database setting."""
    return os.environ.get("LABBIT_XSS_FIRE_DB", "runs/xss-fires.sqlite3")


def read_xss_fire_public_base_url() -> str:
    """Read the collector's advertised URL for displaying issued probes."""
    return os.environ.get("LABBIT_XSS_FIRE_PUBLIC_BASE_URL", "").strip()


def ui_xss_browser_enabled() -> bool:
    """Enable UI-owned XSS browser requests by default; opt out with =0."""
    return os.environ.get("HARNESS_UI_XSS_BROWSER_ENABLED", "1") == "1"


def ui_xss_local_signer_status_enabled() -> bool:
    """Enable read-only local signer health requests by default; opt out with =0."""
    return os.environ.get("HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED", "1") == "1"


def read_claude_cli_executable() -> str:
    """Operator override of the Claude Code CLI executable (empty when unset)."""
    return os.environ.get("HARNESS_CLAUDE_CLI_BIN", "").strip()


def claude_code_environment() -> dict[str, str]:
    """Keep executable discovery, native sign-in paths, and OS keyring access."""
    names = (
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "CLAUDE_CONFIG_DIR",
        "XDG_CONFIG_HOME",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
    )
    return {name: os.environ[name] for name in names if name in os.environ}


# ModelConfig 숫자 필드 허용 범위의 유일한 정의. 직접 생성(`ModelConfig(...)`)과 provider-1
# JSON 파서가 같은 표를 읽으므로 두 경로의 판정이 갈라지지 않는다.
MODEL_TIMEOUT_MAX_S = 86_400.0  # 모델 HTTP 요청 1회: 최대 하루
MODEL_TEMPERATURE_MAX = 2.0
MODEL_MAX_RETRIES_MAX = 20
MODEL_RETRY_BACKOFF_MAX_S = 3_600.0  # 재시도 1회 대기: 최대 한 시간
# JSON 소비자(브라우저 UI, 제공자 API)가 정확히 표현하는 최대 정수(2**53 - 1).
MODEL_TOKEN_COUNT_MAX = 9_007_199_254_740_991

# key -> (minimum, minimum_inclusive, maximum)
_MODEL_NUMBER_BOUNDS: Mapping[str, tuple[float, bool, float]] = MappingProxyType(
    {
        "timeout_s": (0.0, False, MODEL_TIMEOUT_MAX_S),
        "temperature": (0.0, True, MODEL_TEMPERATURE_MAX),
        "retry_backoff_base_s": (0.0, False, MODEL_RETRY_BACKOFF_MAX_S),
        "retry_backoff_max_s": (0.0, False, MODEL_RETRY_BACKOFF_MAX_S),
    }
)
# key -> (minimum, maximum). max_output_tokens의 0은 "상한 없음"이며 None으로 정규화된다.
_MODEL_INTEGER_BOUNDS: Mapping[str, tuple[int, int]] = MappingProxyType(
    {
        "max_output_tokens": (0, MODEL_TOKEN_COUNT_MAX),
        "max_retries": (0, MODEL_MAX_RETRIES_MAX),
        "context_window_tokens": (1, MODEL_TOKEN_COUNT_MAX),
        "context_output_reserve_tokens": (1, MODEL_TOKEN_COUNT_MAX),
    }
)
_MODEL_OPTIONAL_INTEGERS = frozenset(
    {"max_output_tokens", "context_window_tokens", "context_output_reserve_tokens"}
)


def _bounded_number(prefix: str, key: str, value: object) -> float:
    """Validate one ModelConfig float field; never converts before the range check."""
    minimum, inclusive, maximum = _MODEL_NUMBER_BOUNDS[key]
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or (isinstance(value, float) and not math.isfinite(value))
    ):
        raise ConfigError(f"{prefix}{key} must be a finite number")
    if value < minimum or (value == minimum and not inclusive):
        operator = ">=" if inclusive else ">"
        raise ConfigError(f"{prefix}{key} must be {operator} {minimum:g}")
    # int와 float의 비교는 정확하므로 10**400 같은 값도 float() 변환(OverflowError) 전에 걸린다.
    if value > maximum:
        raise ConfigError(f"{prefix}{key} must be <= {maximum:g}")
    return float(value)


# Planner transcript replay for stateless Responses clients (ModelConfig.cross_round_delta).
CROSS_ROUND_DELTA_ROUNDS_DEFAULT = 4
CROSS_ROUND_DELTA_ROUNDS_MAX = 8

# Model failover chain (ENH-11): provider-1 `fallback_provider_files` and `failover_cooldown_s`.
FAILOVER_MAX_FALLBACKS = 4
FAILOVER_COOLDOWN_DEFAULT_S = 60.0
FAILOVER_COOLDOWN_MAX_S = 86_400.0


def _failover_cooldown(prefix: str, value: object) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not 0 <= value <= FAILOVER_COOLDOWN_MAX_S
    ):
        raise ConfigError(
            f"{prefix}failover_cooldown_s must be a number from 0 to {FAILOVER_COOLDOWN_MAX_S:g}"
        )
    return float(value)


def _cross_round_delta_rounds(prefix: str, value: object) -> int:
    if type(value) is not int or not 1 <= value <= CROSS_ROUND_DELTA_ROUNDS_MAX:
        raise ConfigError(
            f"{prefix}cross_round_delta_rounds must be an integer from 1 to "
            f"{CROSS_ROUND_DELTA_ROUNDS_MAX}"
        )
    return value


def _bounded_integer(prefix: str, key: str, value: object) -> int:
    minimum, maximum = _MODEL_INTEGER_BOUNDS[key]
    if type(value) is not int or value < minimum:
        expected = "a positive integer" if minimum == 1 else f"an integer >= {minimum}"
        raise ConfigError(f"{prefix}{key} must be {expected}")
    if value > maximum:
        raise ConfigError(f"{prefix}{key} must be <= {maximum}")
    return value


@dataclass(frozen=True, slots=True)
class ModelConfig:
    """OpenAI 호환 엔드포인트 설정. LM Studio / vLLM / OpenAI 를 값만 바꿔 쓴다."""

    base_url: str = "http://localhost:1234/v1"
    model: str = "qwen/qwen3.8-27b"
    api_key: str = field(default="lm-studio", repr=False)
    timeout_s: float = 600.0
    temperature: float = 0.0
    max_output_tokens: int | None = None
    reasoning_effort: str = "none"  # 빈 문자열이면 요청에 넣지 않는다
    max_retries: int = 2  # 일시적 오류(연결, 408, 429, 5xx) 재시도 횟수
    retry_backoff_base_s: float = 1.0  # 재시도 지수 백오프 초기 대기(초)
    retry_backoff_max_s: float = 60.0  # 재시도 대기 상한(초)
    api_key_env: str = field(default="LLM_API_KEY", compare=False)
    provider_file: str = field(default="", compare=False)
    context_window_tokens: int | None = None
    context_output_reserve_tokens: int | None = None
    # 요청 프리픽스 캐시 라우팅 힌트. 비밀값이 아닌 안전 문자열만 허용한다(None이면 생략).
    prompt_cache_key: str | None = None
    # True인 제공자에서만 tool_choice="none" 요청이 tools 배열을 유지한다(캐시 프리픽스 보존).
    # False(기본)이면 tool_choice="none" 요청은 기존처럼 도구 없는 요청으로 보낸다.
    supports_tool_choice_none: bool = False
    # 요청 형식. "openai_responses"(기본, OpenAI Responses 호환) 또는 "anthropic"(Messages API).
    api_format: str = "openai_responses"
    # api_format="anthropic"일 때 보내는 anthropic-version 헤더 값.
    anthropic_version: str = "2023-06-01"
    # api_format="anthropic" 전용 프롬프트 캐시 TTL. None·"5m"은 기본 5분, "1h"는 tools·system
    # 브레이크포인트를 1시간으로 유지한다(메시지 브레이크포인트는 5분).
    prompt_cache_ttl: str | None = None
    # api_format="claude_cli" 전용: 공식 Claude Code CLI 실행 파일(PATH의 명령 이름 또는 절대
    # 경로). 빈 문자열이면 HARNESS_CLAUDE_CLI_BIN, 그다음 PATH의 "claude"를 쓴다.
    cli_executable: str = ""
    # 인증 방식. "api_key"(기본)는 api_key를 보내고, "openai_oauth"는 'Sign in with ChatGPT'
    # 액세스 토큰을 요청마다 읽어 보낸다(api_key·api_key_env는 쓰지 않는다).
    auth_mode: str = "api_key"
    # OpenAI Responses API 전용 access_programs.cyber 티어(예: "daybreak_blue"). None이면 생략.
    access_programs_cyber: str | None = None
    # api_format="openai_responses" 전용 옵트인. True이면 세션을 이어 쓰지 않는(stateless) 이
    # 클라이언트에게도 플래너가 라운드 사이 대화(스냅샷 + 상태 변경 목록)를 통째로 다시 보낸다
    # (planner/round_session.py). 기본 False는 매 라운드 [system, user(state)] 두 메시지 그대로다.
    cross_round_delta: bool = False
    # cross_round_delta가 켜졌을 때 한 스냅샷 위에 이어 붙일 수 있는 라운드 수(1..8).
    cross_round_delta_rounds: int = CROSS_ROUND_DELTA_ROUNDS_DEFAULT
    # Ordered failover chain (provider-1 `fallback_provider_files`): providers tried in order
    # when this one fails transiently (timeout, 429/quota, 5xx, connection error); see
    # `base_harness.model.failover`. A fallback has no fallbacks of its own. Empty: no failover.
    fallbacks: tuple[ModelConfig, ...] = ()
    # Seconds a provider of the chain that failed transiently is skipped before it is retried.
    failover_cooldown_s: float = FAILOVER_COOLDOWN_DEFAULT_S

    def __post_init__(self) -> None:
        if type(self.max_output_tokens) is int and self.max_output_tokens == 0:
            object.__setattr__(self, "max_output_tokens", None)

        where = f"provider file {self.provider_file} " if self.provider_file else ""
        if type(self.supports_tool_choice_none) is not bool:
            raise ConfigError(f"{where}supports_tool_choice_none must be a boolean")
        if self.api_format not in API_FORMATS:
            raise ConfigError(
                f"{where}api_format must be one of {sorted(API_FORMATS)}, got {self.api_format!r}"
            )
        if self.auth_mode not in AUTH_MODES:
            raise ConfigError(
                f"{where}auth_mode must be one of {sorted(AUTH_MODES)}, got {self.auth_mode!r}"
            )
        if self.auth_mode == "openai_oauth":
            # The token is a ChatGPT-plan credential for one resource; it is never sent to
            # another host, and that route rejects an output-token limit.
            if self.api_format != "openai_responses":
                raise ConfigError(
                    f"{where}auth_mode 'openai_oauth' requires api_format 'openai_responses'"
                )
            if self.base_url.rstrip("/") != OPENAI_OAUTH_BASE_URL:
                raise ConfigError(
                    f"{where}auth_mode 'openai_oauth' requires base_url {OPENAI_OAUTH_BASE_URL}"
                )
            if self.max_output_tokens is not None:
                raise ConfigError(
                    f"{where}max_output_tokens is not supported with auth_mode 'openai_oauth'"
                )
        if not _is_calendar_date(self.anthropic_version):
            raise ConfigError(f"{where}anthropic_version must be an ASCII YYYY-MM-DD date")
        if self.prompt_cache_ttl is not None:
            if self.prompt_cache_ttl not in PROMPT_CACHE_TTLS:
                raise ConfigError(
                    f"{where}prompt_cache_ttl must be one of {sorted(PROMPT_CACHE_TTLS)}"
                )
            if self.api_format != "anthropic":
                raise ConfigError(f"{where}prompt_cache_ttl requires api_format 'anthropic'")
        if self.cli_executable:
            if self.api_format != "claude_cli":
                raise ConfigError(f"{where}executable requires api_format 'claude_cli'")
            if not valid_cli_executable(self.cli_executable):
                raise ConfigError(
                    f"{where}executable must be a command name or an absolute path"
                )
        if type(self.cross_round_delta) is not bool:
            raise ConfigError(f"{where}cross_round_delta must be a boolean")
        _cross_round_delta_rounds(where, self.cross_round_delta_rounds)
        if self.api_format != "openai_responses" and (
            self.cross_round_delta
            or self.cross_round_delta_rounds != CROSS_ROUND_DELTA_ROUNDS_DEFAULT
        ):
            raise ConfigError(
                f"{where}cross_round_delta requires api_format 'openai_responses'"
            )
        if self.api_format == "claude_cli" and self.api_key:
            # The adapter never sends a key: the CLI's own `claude auth login` session is used.
            raise ConfigError(f"{where}api_format 'claude_cli' takes no API key")
        if self.api_format == "anthropic" and not _secure_credential_url(self.base_url):
            raise ConfigError(
                f"{where}base_url must use https for api_format 'anthropic' "
                "(plain http is allowed only for loopback hosts)"
            )
        for key in _MODEL_NUMBER_BOUNDS:
            _bounded_number(where, key, getattr(self, key))
        for key in _MODEL_INTEGER_BOUNDS:
            value = getattr(self, key)
            if value is not None or key not in _MODEL_OPTIONAL_INTEGERS:
                _bounded_integer(where, key, value)
        if self.retry_backoff_max_s < self.retry_backoff_base_s:
            raise ConfigError(
                f"{where}retry_backoff_max_s must be greater than or equal to retry_backoff_base_s"
            )
        if self.prompt_cache_key is not None:
            validate_prompt_cache_key(self.prompt_cache_key, where=where)
            if self.api_key and self.prompt_cache_key == self.api_key:
                raise ConfigError(f"{where}prompt_cache_key must not be a secret")
        _failover_cooldown(where, self.failover_cooldown_s)
        if type(self.fallbacks) is not tuple or not all(
            isinstance(fallback, ModelConfig) for fallback in self.fallbacks
        ):
            raise ConfigError(f"{where}fallbacks must be a tuple of ModelConfig")
        if len(self.fallbacks) > FAILOVER_MAX_FALLBACKS:
            raise ConfigError(f"{where}fallbacks allows at most {FAILOVER_MAX_FALLBACKS} providers")
        if any(fallback.fallbacks for fallback in self.fallbacks):
            raise ConfigError(f"{where}a fallback provider must not have fallbacks of its own")

        window = self.context_window_tokens
        reserve = self.context_output_reserve_tokens
        if window is None:
            if reserve is not None:
                raise ConfigError(
                    f"{where}context_output_reserve_tokens requires context_window_tokens"
                )
            return
        effective_reserve = max(reserve or 0, self.max_output_tokens or 0)
        if effective_reserve >= window:
            raise ConfigError(
                f"{where}max(context_output_reserve_tokens, max_output_tokens) "
                "must be less than context_window_tokens"
            )


API_FORMATS = frozenset({"openai_responses", "anthropic", "claude_cli"})
# `--effort` levels of the official Claude Code CLI (api_format "claude_cli").
CLAUDE_CLI_EFFORTS = frozenset({"low", "medium", "high", "xhigh", "max"})
AUTH_MODES = frozenset({"api_key", "openai_oauth"})
OPENAI_OAUTH_BASE_URL = "https://api.openai.com/v1"


def valid_cli_executable(value: object) -> bool:
    """A bare command name (resolved on PATH) or an absolute path; never a relative path."""
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        return False
    if "\0" in value or "\n" in value or "\r" in value:
        return False
    if os.path.isabs(value):
        return True
    return not any(sep in value for sep in ("/", "\\")) and not value.startswith("-")
PROMPT_CACHE_TTLS = frozenset({"5m", "1h"})
_ANTHROPIC_VERSION = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")


def _is_calendar_date(value: object) -> bool:
    if not isinstance(value, str) or not value.isascii():
        return False
    if not _ANTHROPIC_VERSION.fullmatch(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return False
    return True


def _secure_credential_url(base_url: object) -> bool:
    """https, or plain http to a loopback host only (credentials never cross a network)."""
    if not isinstance(base_url, str):
        return False
    parts = urlsplit(base_url)
    if parts.scheme == "https":
        return True
    if parts.scheme != "http":
        return False
    host = (parts.hostname or "").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False

_PROMPT_CACHE_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")


def validate_prompt_cache_key(value: object, *, where: str = "") -> str:
    """Return a safe prompt_cache_key or raise ConfigError.

    The key is sent to the provider verbatim and lands in exchange logs, so only short,
    plain identifiers are allowed: 1-64 chars of letters, digits, '.', '_', ':' or '-',
    starting with a letter or digit. Callers must never derive it from a secret.
    """
    if not isinstance(value, str) or not _PROMPT_CACHE_KEY.fullmatch(value):
        raise ConfigError(
            f"{where}prompt_cache_key must be 1-64 characters of letters, digits, "
            "'.', '_', ':' or '-' starting with a letter or digit"
        )
    return value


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
    # None means use the tool's default; an explicit 20_000 is still an override.
    max_output_chars: int | None = None
    max_response_bytes: int = 1_000_000  # HTTP 응답 본문 수신 상한(초과분은 버리고 잘림 표시)

    @property
    def public_output_chars(self) -> int:
        return 20_000 if self.max_output_chars is None else self.max_output_chars


@dataclass(frozen=True, slots=True)
class PentestOracleSettings:
    """The pentest_oracle tool of one run. Every value comes from the experiment declaration.

    `python` is the interpreter of the environment the pinned ptai version is installed in;
    `bundles` names the oracle capability bundles enabled for the run. `max_requests` bounds the
    requests of one call (the baseline replay included), `timeout_s` the whole call.
    """

    python: str
    ptai_version: str
    bundles: tuple[str, ...]
    intensity: str = "normal"
    max_requests: int = 40
    timeout_s: float = 120.0


@dataclass(frozen=True, slots=True)
class Approval:
    """상태 변경 요청 하나에 대한 명시적 허용 기록.

    도구·메서드·URL이 일치하는 호출만 허용한다. URL의 호스트와 경로에 `*`를 쓸 수 있다.
    `max_calls`는 실제 실행 횟수 예산이고, `expires_at`(ISO 8601)이 지나면 무효다.
    """

    approval_ref: str
    tool: str
    method: str  # 대문자 HTTP 메서드
    url: str  # 쿼리 제외; 호스트·경로의 *만 와일드카드로 해석
    max_calls: int = 1
    expires_at: str = ""  # 빈 문자열이면 만료 없음
    note: str = ""  # 승인자, 복구·중복 방지 방법 등


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Policy Guard 허용 범위. 비어 있으면 해당 종류의 접근을 전부 거부한다."""

    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")  # "host" 또는 "host:port"
    allowed_url_paths: tuple[str, ...] = ()  # 비어 있으면 호스트 전체, '/api/**'는 하위 경로
    allowed_paths: tuple[str, ...] = ()  # 읽기를 허용할 디렉터리(절대 경로로 해석)
    repeat_safe_get_targets: tuple[str, ...] = ()  # 상태를 바꾸지 않는 정확한 GET 경로
    approvals: tuple[Approval, ...] = ()  # 상태 변경 도구는 일치하는 기록이 있을 때만 실행
    # ENH-08 (Coverage Unlock): frozen `$.write_policy`; None (absent) is today's behaviour.
    # Keyword-only and last, so positional construction is unchanged; `replace` keeps it.
    write_policy: WritePolicy | None = field(default=None, kw_only=True)

    def url_scope_error(self, name: str, value: object) -> str | None:
        """Return the scope rejection for a named URL argument, or None if allowed."""
        if not isinstance(value, str):
            return f"{name} must be a URL string"
        url = urlsplit(value)
        if url.scheme not in {"http", "https"} or not url.hostname:
            return f"{name} must use http or https with a host"
        if url.username is not None or url.password is not None:
            return f"{name} must not contain userinfo"
        port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
        for entry in self.allowed_hosts:
            allowed = urlsplit(f"//{entry}")
            if (
                allowed.hostname
                and allowed.hostname.lower() == url.hostname.lower()
                and (allowed.port is None or allowed.port == port)
            ):
                if self.allowed_url_paths and (
                    # A path allowlist is compared as text; a server may resolve these
                    # spellings to another path, so they never match a pattern.
                    url_path_is_ambiguous(url.path or "/")
                    or not any(
                        _url_path_matches(url.path or "/", pattern)
                        for pattern in self.allowed_url_paths
                    )
                ):
                    return f"path for {name} is outside allowed_url_paths"
                return None
        return f"host for {name} is outside allowed_hosts"


_AMBIGUOUS_PATH_ESCAPE = re.compile(
    # Encoded dot, slash, backslash, percent (double encoding), control bytes, or a
    # percent sign that does not start a two-digit hex escape.
    r"%(?:2e|2f|5c|25|[01][0-9a-f]|7f|(?![0-9a-f]{2}))", re.IGNORECASE
)


def url_path_is_ambiguous(path: str) -> bool:
    """True when a server could resolve the path to something other than its literal text.

    Covers empty segments ('//'), backslashes, dot segments (also with ';' parameters, as in
    '/..;/'), and encoded dots, separators, percent signs or control bytes.
    """
    return (
        "\\" in path
        or "//" in path
        or _AMBIGUOUS_PATH_ESCAPE.search(path) is not None
        or any(segment.split(";", 1)[0] in {".", ".."} for segment in unquote(path).split("/"))
    )


def _url_path_matches(path: str, pattern: str) -> bool:
    if not pattern.startswith("/"):
        return False
    if pattern.endswith("/**"):
        prefix = pattern[:-3].rstrip("/") or "/"
        return path == prefix or path.startswith(prefix.rstrip("/") + "/")
    return path == pattern


@dataclass(frozen=True, slots=True)
class HarnessConfig:
    model: ModelConfig = field(default_factory=ModelConfig)
    loop: LoopLimits = field(default_factory=LoopLimits)
    tools: ToolLimits = field(default_factory=ToolLimits)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    log_dir: Path = Path("runs")
    file_download_profile: object | None = None
    capture_model_exchanges: bool = True
    credentials: Mapping[str, str] = field(default_factory=dict, repr=False, compare=False)
    # Raw credentials, including short PINs, can have an origin without a login reference.
    # None denotes an unbound credential. An invalid declaration has no entry.
    credential_origins: Mapping[str, str | None] = field(
        default_factory=dict, repr=False, compare=False, kw_only=True
    )
    login_credentials: Mapping[str, CredentialReference] = field(
        default_factory=lambda: MappingProxyType({}), repr=False, compare=False, kw_only=True
    )
    # UI-entered XSS credentials are a run-local selection. Existing browser_login
    # and BOLA tools continue to receive only login_credentials above.
    xss_login_credentials: Mapping[str, CredentialReference] = field(
        default_factory=lambda: MappingProxyType({}), repr=False, compare=False, kw_only=True
    )
    enable_labbit_e2e_login: bool = field(default=False, kw_only=True)
    xss_fire_public_base_url: str = field(default="", kw_only=True)
    xss_fire_db_path: Path = field(
        default=Path("runs/xss-fires.sqlite3"), kw_only=True
    )
    # Opt-in Layer 3 judge model, set only when a judge provider file is selected explicitly
    # (`judge_provider_file`). Never derived from `model`, `planner_model` or the environment;
    # `None` means the judge is disabled. Keyword-only, so the positional order is unchanged and
    # `planner_model`/`worker_profile_models` stay the last fields.
    judge_model: ModelConfig | None = field(default=None, kw_only=True)
    # Planner-only override. `None` means the planner uses `model`, which is always the
    # worker model (and the shared default). Kept last for positional compatibility.
    planner_model: ModelConfig | None = None
    # Per-worker-profile model overrides (`{profile_id: ModelConfig}`); a profile without a
    # key uses `model`. Normalized to a key-sorted read-only mapping. `hash=False` keeps
    # `hash(HarnessConfig(...))` working; equality still compares the contents. Note that
    # `copy.deepcopy` / `dataclasses.asdict` cannot copy a `mappingproxy`. Kept last for
    # positional compatibility.
    worker_profile_models: Mapping[str, ModelConfig] = field(
        default_factory=lambda: MappingProxyType({}), hash=False
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "credential_origins", MappingProxyType(dict(self.credential_origins))
        )
        if not isinstance(self.login_credentials, MappingProxyType):
            object.__setattr__(
                self, "login_credentials", MappingProxyType(dict(self.login_credentials))
            )
        if not isinstance(self.xss_login_credentials, MappingProxyType):
            object.__setattr__(
                self, "xss_login_credentials", MappingProxyType(dict(self.xss_login_credentials))
            )
        if not isinstance(self.worker_profile_models, Mapping):
            raise ConfigError("worker_profile_models must be a mapping")
        normalized: dict[str, ModelConfig] = {}
        for profile_id in sorted(self.worker_profile_models, key=str):
            cfg = self.worker_profile_models[profile_id]
            _check_worker_profile_id(profile_id)
            if not isinstance(cfg, ModelConfig):
                raise ConfigError(
                    f"worker_profile_models[{profile_id!r}] must be a ModelConfig"
                )
            normalized[profile_id] = cfg
        object.__setattr__(self, "worker_profile_models", MappingProxyType(normalized))

    @property
    def effective_planner_model(self) -> ModelConfig:
        """The model configuration the planner role uses (`planner_model` or `model`)."""
        return self.planner_model if self.planner_model is not None else self.model

    def worker_model_for(self, profile_id: str) -> ModelConfig:
        """The model configuration worker profile `profile_id` uses (override or `model`)."""
        return self.worker_profile_models.get(profile_id, self.model)

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        dotenv_path: Path | None = None,
        provider_file: str | os.PathLike[str] | None = None,
        api_key_override: str | None = None,
        planner_provider_file: str | os.PathLike[str] | None = None,
        worker_provider_file: str | os.PathLike[str] | None = None,
        planner_api_key_override: str | None = None,
        worker_api_key_override: str | None = None,
        role: ProviderRole = "both",
        worker_profile_provider_files: Mapping[str, str | os.PathLike[str]] | None = None,
        worker_profile_api_key_overrides: Mapping[str, str] | None = None,
        judge_provider_file: str | os.PathLike[str] | None = None,
        judge_api_key_override: str | None = None,
    ) -> HarnessConfig:
        """환경 변수와 provider-1 JSON에서 설정을 만든다.

        `env=None`이면 `.env`를 덮어쓰지 않고 읽은 뒤(프로세스 환경이 우선) `os.environ`을
        읽는다. `env`를 주면 그 매핑만 읽는다(`.env`와 `os.environ` 모두 무시). 모델 설정은
        provider JSON에서만 오며, 비어 있지 않은 레거시 LLM_* 모델 변수는 오류다.
        Provider files are chosen per role by `resolve_role_provider_files` (arguments are
        one layer above the environment: `arg_R > arg_shared > LLM_<R>_PROVIDER_FILE >
        LLM_PROVIDER_FILE`). `role="both"` loads both roles; `model` is the worker and
        `planner_model` is set only when the planner configuration differs by value.
        `role="planner"`/`"worker"` resolves and loads only that role and returns it as
        `model` with `planner_model=None`.
        API key overrides are in-memory for this run only. Role-specific overrides take
        precedence over the shared `api_key_override`; environment variables are unchanged.

        `worker_profile_provider_files` (`{profile_id: provider file}`, `role="both"` only)
        loads one provider per worker profile into `worker_profile_models`. Every declared
        profile is kept with its own `provider_file`, even when its configuration equals the
        worker's. Profile ids are validated before any provider file is opened.
        `worker_profile_api_key_overrides` supplies in-memory keys for selected profile
        providers; the keys are not stored in the resulting provider selection records.

        `judge_provider_file` (opt-in) loads the Layer 3 judge model into `judge_model` with the
        same provider-1 loader. It has no environment fallback and never inherits
        `provider_file` or a role file: omitted (or blank) leaves `judge_model=None`.
        `judge_api_key_override` is an in-memory key for the judge provider only; the shared
        `api_key_override` is not applied to it.
        """
        if env is None:
            load_dotenv(dotenv_path)  # 이미 설정된 환경 변수가 우선한다
            env = os.environ
        legacy = [name for name in LEGACY_MODEL_ENV if env.get(name, "").strip()]
        if legacy:
            raise ConfigError(
                f"legacy model environment variables are no longer supported: {', '.join(legacy)}; "
                "model settings are read only from the provider-1 JSON file; move them into the "
                "JSON and remove them from the environment/.env"
            )
        model, planner_model, profile_models = _load_role_models(
            env,
            provider_file=provider_file,
            planner_provider_file=planner_provider_file,
            worker_provider_file=worker_provider_file,
            api_key_override=api_key_override,
            planner_api_key_override=planner_api_key_override,
            worker_api_key_override=worker_api_key_override,
            role=role,
            worker_profile_provider_files=worker_profile_provider_files,
            worker_profile_api_key_overrides=worker_profile_api_key_overrides,
        )
        judge_model = _load_judge_model(
            env,
            judge_provider_file=judge_provider_file,
            judge_api_key_override=judge_api_key_override,
        )
        capture = env.get("HARNESS_CAPTURE_MODEL_EXCHANGES", "1").strip()
        if capture not in {"0", "1"}:
            raise ConfigError("HARNESS_CAPTURE_MODEL_EXCHANGES must be 0 or 1")
        enable_labbit_e2e = env.get("HARNESS_ENABLE_LABBIT_E2E_LOGIN", "0").strip()
        if enable_labbit_e2e not in {"0", "1"}:
            raise ConfigError("HARNESS_ENABLE_LABBIT_E2E_LOGIN must be 0 or 1")
        xss_fire_base = env.get("LABBIT_XSS_FIRE_PUBLIC_BASE_URL", "").strip()
        if xss_fire_base:
            try:
                fire_url = urlsplit(xss_fire_base)
                valid_port = fire_url.port is None or fire_url.port > 0
            except ValueError as exc:
                raise ConfigError("LABBIT_XSS_FIRE_PUBLIC_BASE_URL is invalid") from exc
            if (
                any(ord(character) < 32 for character in xss_fire_base)
                or any(character.isspace() for character in xss_fire_base)
                or fire_url.scheme not in {"http", "https"}
                or not fire_url.hostname
                or not valid_port
                or fire_url.username is not None
                or fire_url.password is not None
                or fire_url.path not in {"", "/"}
                or fire_url.query
                or fire_url.fragment
                or (
                    fire_url.scheme == "http"
                    and fire_url.hostname.lower() not in {"localhost", "127.0.0.1", "::1"}
                )
            ):
                raise ConfigError(
                    "LABBIT_XSS_FIRE_PUBLIC_BASE_URL must be an HTTPS origin "
                    "or a local HTTP origin"
                )
            xss_fire_base = xss_fire_base.rstrip("/")
        xss_fire_db = env.get("LABBIT_XSS_FIRE_DB", "runs/xss-fires.sqlite3").strip()
        if not xss_fire_db:
            raise ConfigError("LABBIT_XSS_FIRE_DB must not be blank")
        raw_credentials: dict[str, tuple[str, str]] = {}
        reserved_suffix_ids: list[str] = []
        for name, value in env.items():
            if not name.startswith("HARNESS_CREDENTIAL_") or not value:
                continue
            raw_id = name.removeprefix("HARNESS_CREDENTIAL_")
            if not _CREDENTIAL_ID_RE.fullmatch(raw_id):
                continue
            if raw_id.endswith(_CREDENTIAL_RESERVED_SUFFIXES):
                reserved_suffix_ids.append(raw_id)
                continue
            raw_credentials[raw_id.lower()] = (raw_id, value)
        for raw_id in sorted(reserved_suffix_ids):
            for suffix in _CREDENTIAL_RESERVED_SUFFIXES:
                if raw_id.endswith(suffix):
                    base_raw_id = raw_id[: -len(suffix)]
                    if base_raw_id.lower() not in raw_credentials:
                        logger.warning(
                            "ignoring unpaired login credential variable %r: "
                            "no matching base credential",
                            raw_id.lower(),
                        )
                    break
        login_credentials: dict[str, CredentialReference] = {}
        credential_origins: dict[str, str | None] = {}
        invalid_origin_ids: set[str] = set()
        for cred_id in sorted(raw_credentials):
            raw_id, password = raw_credentials[cred_id]
            raw_origin = env.get(f"HARNESS_CREDENTIAL_{raw_id}_ORIGIN", "").strip()
            normalized_origin = _normalize_credential_origin(raw_origin) if raw_origin else None
            if raw_origin and normalized_origin is None:
                # Fail closed: an operator who scoped the credential never meant it unbound,
                # so it is dropped from `credentials` too, not only from the references.
                logger.warning("skipping scoped credential reference %r: invalid _ORIGIN", cred_id)
                invalid_origin_ids.add(cred_id)
                continue
            credential_origins[cred_id] = normalized_origin
            user_id = env.get(f"HARNESS_CREDENTIAL_{raw_id}_USER", "").strip()
            if not user_id:
                logger.warning("skipping login credential reference %r: missing _USER", cred_id)
                continue
            if len(password) < _MIN_CREDENTIAL_PASSWORD_LEN:
                logger.warning(
                    "skipping login credential reference %r: does not meet minimum length",
                    cred_id,
                )
                continue
            if _WEAK_OVERMASK_PASSWORD_RE.fullmatch(password):
                logger.warning(
                    "login credential reference %r uses a short lowercase/digit password "
                    "that may cause over-masking in tool outputs",
                    cred_id,
                )
            login_credentials[cred_id] = CredentialReference(
                credential_id=cred_id,
                user_id=user_id,
                password=password,
                origin=normalized_origin,
            )
        credentials = MappingProxyType({
            cred_id: value for cred_id, (_, value) in raw_credentials.items()
            if cred_id not in invalid_origin_ids
        })
        d_loop, d_tools, d_policy = LoopLimits(), ToolLimits(), PolicyConfig()
        return cls(
            model=model,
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
                    env, "HARNESS_MAX_TOOL_OUTPUT_CHARS", d_tools.public_output_chars
                ) if env.get("HARNESS_MAX_TOOL_OUTPUT_CHARS") else None,
                max_response_bytes=_int(
                    env, "HARNESS_MAX_RESPONSE_BYTES", d_tools.max_response_bytes
                ),
            ),
            policy=PolicyConfig(
                allowed_hosts=_csv(env, "HARNESS_ALLOWED_HOSTS", d_policy.allowed_hosts),
                allowed_url_paths=_csv(
                    env, "HARNESS_ALLOWED_URL_PATHS", d_policy.allowed_url_paths
                ),
                allowed_paths=_csv(env, "HARNESS_ALLOWED_PATHS", d_policy.allowed_paths),
                repeat_safe_get_targets=_csv(
                    env, "HARNESS_XSS_REPEAT_SAFE_GET_TARGETS", d_policy.repeat_safe_get_targets
                ),
                approvals=load_approvals(env.get("HARNESS_APPROVALS_FILE", "")),
            ),
            log_dir=Path(env.get("HARNESS_LOG_DIR", "runs")),
            capture_model_exchanges=capture == "1",
            credentials=credentials,
            credential_origins=credential_origins,
            planner_model=planner_model,
            judge_model=judge_model,
            login_credentials=MappingProxyType(login_credentials),
            enable_labbit_e2e_login=enable_labbit_e2e == "1",
            xss_fire_public_base_url=xss_fire_base,
            xss_fire_db_path=Path(xss_fire_db),
            worker_profile_models=profile_models,
        )


LEGACY_MODEL_ENV: tuple[str, ...] = (
    "LLM_BASE_URL",
    "LLM_MODEL",
    "LLM_TIMEOUT",
    "LLM_TEMPERATURE",
    "LLM_MAX_TOKENS",
    "LLM_REASONING_EFFORT",
    "LLM_MAX_RETRIES",
)


def resolve_provider_file(
    env: Mapping[str, str], provider_file: str | os.PathLike[str] | None = None
) -> Path:
    """인자가 우선, 없으면 env['LLM_PROVIDER_FILE']. 상대 경로는 열 때 CWD 기준이다."""
    if provider_file is not None and os.fspath(provider_file) != "":
        return Path(provider_file)
    selected = env.get("LLM_PROVIDER_FILE", "").strip()
    if selected:
        return Path(selected)
    raise ConfigError(
        "no model provider file selected: pass provider_file/--provider-file "
        "or set LLM_PROVIDER_FILE to a provider-1 JSON file"
    )


ProviderRole = Literal["both", "planner", "worker"]
_ROLE_ENV = {"planner": "LLM_PLANNER_PROVIDER_FILE", "worker": "LLM_WORKER_PROVIDER_FILE"}


class RoleProviderConfigError(ConfigError):
    """A provider selection/load failure attributed to a role.

    `role` is `"planner"`, `"worker"`, `"both"` (both roles failed on the same
    selection, reported once) or `"worker_profile"` (a per-worker-profile provider failed;
    `profile_id` names the profile). The message names the role and the provider path.
    """

    def __init__(self, role: str, message: str, *, profile_id: str | None = None) -> None:
        super().__init__(message)
        self.role = role
        self.profile_id = profile_id


def _check_worker_profile_id(profile_id: object) -> str:
    """Return a valid, non-reserved worker profile id or raise ConfigError."""
    if not isinstance(profile_id, str) or not WORKER_PROFILE_ID_RE.fullmatch(profile_id):
        shown = profile_id[:64] if isinstance(profile_id, str) else profile_id
        raise ConfigError(f"invalid worker profile id {shown!r}")
    if profile_id == REVIEW_PROFILE_ID:
        raise ConfigError(
            f"worker profile id {profile_id!r} is reserved for private retrospective review"
        )
    return profile_id


def _selected(value: str | os.PathLike[str] | None) -> str | None:
    if value is None:
        return None
    text = os.fspath(value)
    return text if text.strip() else None


def resolve_role_provider_files(
    env: Mapping[str, str],
    *,
    provider_file: str | os.PathLike[str] | None = None,
    planner_provider_file: str | os.PathLike[str] | None = None,
    worker_provider_file: str | os.PathLike[str] | None = None,
    role: ProviderRole = "both",
) -> dict[str, tuple[Path, str]]:
    """Resolve the provider-1 file for each requested role as `{role: (path, source)}`.

    Order for role R: `<R>_provider_file` argument > `provider_file` argument >
    `env[LLM_<R>_PROVIDER_FILE]` > `env[LLM_PROVIDER_FILE]`. Empty or whitespace-only values
    count as unset. `source` is `"argument"` or the name of the environment variable used.
    Relative paths are opened relative to the CWD. Pure: no file I/O.
    """
    arguments = {"planner": planner_provider_file, "worker": worker_provider_file}
    roles = ("planner", "worker") if role == "both" else (role,)
    selections: dict[str, tuple[Path, str]] = {}
    missing: list[str] = []
    for name in roles:
        chosen = _selected(arguments[name]) or _selected(provider_file)
        if chosen is not None:
            selections[name] = (Path(chosen), "argument")
            continue
        for env_name in (_ROLE_ENV[name], "LLM_PROVIDER_FILE"):
            value = env.get(env_name, "").strip()
            if value:
                selections[name] = (Path(value), env_name)
                break
        else:
            missing.append(name)
    if missing:
        label = missing[0] if len(missing) == 1 else "both"
        prefix = "" if label == "both" or role != "both" else f"{label} provider: "
        flags = (
            "provider_file/--provider-file"
            if label == "both" or role != "both"
            else f"{label}_provider_file/--{label}-provider-file or provider_file/--provider-file"
        )
        env_names = " or ".join(
            [_ROLE_ENV[name] for name in missing] + ["LLM_PROVIDER_FILE"]
        )
        raise RoleProviderConfigError(
            label if role == "both" else role,
            f"{prefix}no model provider file selected: pass {flags} "
            f"or set {env_names} to a provider-1 JSON file",
        )
    return selections


def selected_role_provider_file(
    role: Literal["planner", "worker"],
    env: Mapping[str, str] | None = None,
    *,
    provider_file: str | os.PathLike[str] | None = None,
) -> tuple[Path, str]:
    """`(path, source)` that `HarnessConfig.from_env(provider_file=..., role=role)` selects.

    `env=None` reads `os.environ` (call after `from_env` has loaded `.env`).
    """
    selection = resolve_role_provider_files(
        os.environ if env is None else env, provider_file=provider_file, role=role
    )
    return selection[role]


def _load_role(
    path: Path, env: Mapping[str, str], role: str, *, api_key_override: str | None = None
) -> ModelConfig:
    try:
        return load_model_config(path, env, api_key_override=api_key_override)
    except RoleProviderConfigError:
        raise
    except ConfigError as exc:
        message = str(exc) if role == "both" else f"{role} provider: {exc}"
        raise RoleProviderConfigError(role, message) from exc


def _load_role_models(
    env: Mapping[str, str],
    *,
    provider_file: str | os.PathLike[str] | None,
    planner_provider_file: str | os.PathLike[str] | None,
    worker_provider_file: str | os.PathLike[str] | None,
    api_key_override: str | None,
    planner_api_key_override: str | None,
    worker_api_key_override: str | None,
    role: ProviderRole,
    worker_profile_provider_files: Mapping[str, str | os.PathLike[str]] | None = None,
    worker_profile_api_key_overrides: Mapping[str, str] | None = None,
) -> tuple[ModelConfig, ModelConfig | None, dict[str, ModelConfig]]:
    """Return `(model, planner_model, worker_profile_models)` for `HarnessConfig`.

    See `from_env`. Profile ids are checked before any provider file is opened; profiles
    are never dropped by value equality (each keeps its own `provider_file`).
    """
    profile_files = dict(worker_profile_provider_files or {})
    if profile_files and role != "both":
        raise ConfigError("worker_profile_provider_files requires role='both'")
    if worker_profile_api_key_overrides is not None and not isinstance(
        worker_profile_api_key_overrides, Mapping
    ):
        raise ConfigError("worker_profile_api_key_overrides must be a mapping")
    profile_keys = dict(worker_profile_api_key_overrides or {})
    if profile_keys and role != "both":
        raise ConfigError("worker_profile_api_key_overrides requires role='both'")
    for profile_id in profile_files:
        _check_worker_profile_id(profile_id)
    for profile_id, key in profile_keys.items():
        _check_worker_profile_id(profile_id)
        if profile_id not in profile_files:
            raise ConfigError("worker_profile_api_key_overrides has an unselected profile")
        if not isinstance(key, str) or not key:
            raise ConfigError("worker_profile_api_key_overrides requires non-empty keys")
    selections = resolve_role_provider_files(
        env,
        provider_file=provider_file,
        planner_provider_file=planner_provider_file,
        worker_provider_file=worker_provider_file,
        role=role,
    )
    planner_key = (
        planner_api_key_override if planner_api_key_override is not None else api_key_override
    )
    worker_key = (
        worker_api_key_override
        if worker_api_key_override is not None else api_key_override
    )
    if role != "both":
        key = planner_key if role == "planner" else worker_key
        return _load_role(selections[role][0], env, role, api_key_override=key), None, {}
    planner_path, worker_path = selections["planner"][0], selections["worker"][0]
    if planner_path == worker_path and planner_key == worker_key:
        # Same selection: load once and report a failure once, without a role prefix.
        worker_cfg = _load_role(worker_path, env, "both", api_key_override=worker_key)
        planner_cfg = None
    else:
        loaded_planner = _load_role(
            planner_path, env, "planner", api_key_override=planner_key
        )
        worker_cfg = _load_role(worker_path, env, "worker", api_key_override=worker_key)
        # Value equality (wire-relevant fields only) decides whether the roles really differ.
        planner_cfg = None if loaded_planner == worker_cfg else loaded_planner
    return worker_cfg, planner_cfg, _load_profile_models(profile_files, env, profile_keys)


def _load_judge_model(
    env: Mapping[str, str],
    *,
    judge_provider_file: str | os.PathLike[str] | None,
    judge_api_key_override: str | None,
) -> ModelConfig | None:
    """Load the opt-in judge model, or None when no judge provider file is selected."""
    chosen = _selected(judge_provider_file)
    if chosen is None:
        if judge_api_key_override is not None:
            raise ConfigError("judge_api_key_override requires judge_provider_file")
        return None
    return _load_role(Path(chosen), env, "judge", api_key_override=judge_api_key_override)


def _load_profile_models(
    profile_files: Mapping[str, str | os.PathLike[str]],
    env: Mapping[str, str],
    api_key_overrides: Mapping[str, str],
) -> dict[str, ModelConfig]:
    """Load profile providers in sorted id order, caching by path and temporary key."""
    loaded: dict[str, ModelConfig] = {}
    cache: dict[tuple[str, str | None], ModelConfig] = {}
    for profile_id in sorted(profile_files):
        path = os.fspath(profile_files[profile_id])
        key_override = api_key_overrides.get(profile_id)
        cache_key = (path, key_override)
        if cache_key not in cache:
            try:
                cache[cache_key] = load_model_config(
                    path, env, api_key_override=key_override
                )
            except ConfigError as exc:
                raise RoleProviderConfigError(
                    "worker_profile",
                    f"worker profile {profile_id!r} provider: {exc}",
                    profile_id=profile_id,
                ) from exc
        loaded[profile_id] = cache[cache_key]
    return loaded


_PROVIDER_REQUIRED = frozenset({"schema_version", "base_url", "model", "api_key_env"})
# auth_mode "openai_oauth" reads no key, so its file may leave api_key_env out or empty.
_PROVIDER_REQUIRED_OAUTH = _PROVIDER_REQUIRED - {"api_key_env"}
_PROVIDER_OPTIONAL = frozenset(
    {
        "timeout_s",
        "temperature",
        "max_output_tokens",
        "context_window_tokens",
        "context_output_reserve_tokens",
        "reasoning",
        "max_retries",
        "retry_backoff_base_s",
        "retry_backoff_max_s",
        "prompt_cache_key",
        "supports_tool_choice_none",
        "api_format",
        "anthropic_version",
        "prompt_cache_ttl",
        "auth_mode",
        "access_programs",
        "cross_round_delta",
        "cross_round_delta_rounds",
        "fallback_provider_files",
        "failover_cooldown_s",
    }
)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
# api_format "claude_cli": no endpoint and no key. Sampling, output-limit and prompt-cache
# fields are absent because the CLI offers no switch for them.
_CLAUDE_CLI_REQUIRED = frozenset({"schema_version", "api_format", "model"})
_CLAUDE_CLI_OPTIONAL = frozenset(
    {
        "executable",
        "timeout_s",
        "context_window_tokens",
        "context_output_reserve_tokens",
        "reasoning",
        "max_retries",
        "retry_backoff_base_s",
        "retry_backoff_max_s",
        "fallback_provider_files",
        "failover_cooldown_s",
    }
)


class _StrictJSONError(ValueError):
    """JSON 문법은 맞지만 strict provider 문서로는 잘못된 경우."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            raise _StrictJSONError(f"duplicate field {key!r}")
        document[key] = value
    return document


def _invalid_json_constant(value: str) -> object:
    raise _StrictJSONError(f"non-finite number {value!r} is not valid")


def load_model_config(
    provider_file: str | os.PathLike[str],
    env: Mapping[str, str],
    *,
    api_key_override: str | None = None,
) -> ModelConfig:
    """유일한 strict provider-1 파서. 비밀값은 실행 override 또는 env에서 읽는다.

    `fallback_provider_files` are loaded too (relative to this file); a key override applies to
    this provider only, each fallback reads the key its own `api_key_env` names.
    """
    return _load_provider(str(provider_file), env, api_key_override, fallbacks_allowed=True)


def _load_provider(
    path: str,
    env: Mapping[str, str],
    api_key_override: str | None,
    *,
    fallbacks_allowed: bool,
) -> ModelConfig:
    where = f"provider file {path}"
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"{where} not found") from exc
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"{where} cannot be read: {exc}") from exc
    return _parse_provider(
        text, env, path, api_key_override, fallbacks_allowed=fallbacks_allowed
    )


def parse_model_config(
    text: str,
    env: Mapping[str, str],
    *,
    source: str,
    api_key_override: str | None = None,
) -> ModelConfig:
    """Validate provider-1 contents already obtained by the caller."""
    return _parse_provider(text, env, source, api_key_override, fallbacks_allowed=True)


def _parse_provider(
    text: str,
    env: Mapping[str, str],
    source: str,
    api_key_override: str | None,
    *,
    fallbacks_allowed: bool,
) -> ModelConfig:
    where = f"provider file {source}"
    try:
        document = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_json_constant,
        )
    except (ValueError, RecursionError) as exc:
        # JSONDecodeError·_StrictJSONError 외에 4300자리를 넘는 정수 리터럴(ValueError)과
        # 과도한 중첩(RecursionError)도 같은 설정 오류로 닫는다.
        raise ConfigError(f"{where} is not valid strict JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ConfigError(f"{where} must contain one JSON object")
    if "api_key" in document:
        raise ConfigError(f"{where} field 'api_key' is forbidden; use 'api_key_env' instead")
    fallbacks, failover_cooldown_s = _provider_fallbacks(
        document, where, source, env, allowed=fallbacks_allowed
    )
    if document.get("api_format") == "claude_cli":
        return replace(
            _parse_claude_cli_config(document, where, source),
            fallbacks=fallbacks,
            failover_cooldown_s=failover_cooldown_s,
        )
    auth_mode = document.get("auth_mode", "api_key")
    if not isinstance(auth_mode, str) or auth_mode not in AUTH_MODES:
        raise ConfigError(f"{where} auth_mode must be one of {sorted(AUTH_MODES)}")
    oauth = auth_mode == "openai_oauth"
    required = _PROVIDER_REQUIRED_OAUTH if oauth else _PROVIDER_REQUIRED
    unknown = sorted(set(document) - _PROVIDER_REQUIRED - _PROVIDER_OPTIONAL)
    missing = sorted(required - set(document))
    if missing or unknown:
        raise ConfigError(f"{where}: missing {missing}, unknown {unknown}")

    schema_version = _provider_string(document, where, "schema_version")
    if schema_version != "provider-1":
        raise ConfigError(f"{where} schema_version must be 'provider-1'")
    base_url = _provider_string(document, where, "base_url")
    parsed_url = urlsplit(base_url)
    if (
        parsed_url.scheme not in {"http", "https"}
        or not parsed_url.netloc
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ConfigError(
            f"{where} base_url must be an http(s) URL without credentials, query, or fragment"
        )
    model = _provider_string(document, where, "model")
    if oauth:
        # The name is kept for display only; neither it nor a key override is read or sent.
        api_key_env = document.get("api_key_env", "")
        if not isinstance(api_key_env, str) or (
            api_key_env and not _ENV_NAME.fullmatch(api_key_env)
        ):
            raise ConfigError(f"{where} api_key_env must be an environment variable name")
        api_key = ""
    else:
        api_key_env = _provider_string(document, where, "api_key_env")
        if not _ENV_NAME.fullmatch(api_key_env):
            raise ConfigError(f"{where} api_key_env must be an environment variable name")
        api_key = api_key_override if api_key_override is not None else env.get(api_key_env)
        if api_key is None or not api_key.strip():
            raise ConfigError(
                f"{where}: environment variable {api_key_env!r} named by api_key_env "
                "is missing or empty"
            )

    defaults = ModelConfig()
    if "reasoning" in document:
        reasoning = document["reasoning"]
        if not isinstance(reasoning, dict) or set(reasoning) != {"effort"}:
            raise ConfigError(f"{where} reasoning must contain only a nonempty effort string")
        effort = reasoning["effort"]
        if not isinstance(effort, str) or not effort.strip():
            raise ConfigError(f"{where} reasoning must contain only a nonempty effort string")
        reasoning_effort = effort.strip()
    else:
        reasoning_effort = ""
    prompt_cache_key = None
    if "prompt_cache_key" in document:
        prompt_cache_key = validate_prompt_cache_key(
            document["prompt_cache_key"], where=f"{where} "
        )
    supports_tool_choice_none = document.get(
        "supports_tool_choice_none", defaults.supports_tool_choice_none
    )
    if type(supports_tool_choice_none) is not bool:
        raise ConfigError(f"{where} supports_tool_choice_none must be a boolean")
    api_format = document.get("api_format", defaults.api_format)
    if not isinstance(api_format, str) or api_format not in API_FORMATS:
        raise ConfigError(f"{where} api_format must be one of {sorted(API_FORMATS)}")
    anthropic_version = defaults.anthropic_version
    if "anthropic_version" in document:
        if api_format != "anthropic":
            raise ConfigError(f"{where} anthropic_version requires api_format 'anthropic'")
        anthropic_version = _provider_string(document, where, "anthropic_version")
    prompt_cache_ttl = None
    if "prompt_cache_ttl" in document:
        if api_format != "anthropic":
            raise ConfigError(f"{where} prompt_cache_ttl requires api_format 'anthropic'")
        prompt_cache_ttl = document["prompt_cache_ttl"]
        if not isinstance(prompt_cache_ttl, str) or prompt_cache_ttl not in PROMPT_CACHE_TTLS:
            raise ConfigError(
                f"{where} prompt_cache_ttl must be one of {sorted(PROMPT_CACHE_TTLS)}"
            )
    access_programs_cyber: str | None = None
    if "access_programs" in document:
        if api_format != "openai_responses":
            raise ConfigError(
                f"{where} access_programs requires api_format 'openai_responses'"
            )
        access_programs = document["access_programs"]
        if not isinstance(access_programs, dict) or set(access_programs) != {"cyber"}:
            raise ConfigError(
                f"{where} access_programs must contain only a nonempty cyber string"
            )
        cyber = access_programs["cyber"]
        if not isinstance(cyber, str) or not cyber.strip():
            raise ConfigError(
                f"{where} access_programs must contain only a nonempty cyber string"
            )
        access_programs_cyber = cyber.strip()
    cross_round_delta = defaults.cross_round_delta
    cross_round_delta_rounds = defaults.cross_round_delta_rounds
    if "cross_round_delta" in document or "cross_round_delta_rounds" in document:
        if api_format != "openai_responses":
            raise ConfigError(
                f"{where} cross_round_delta requires api_format 'openai_responses'"
            )
        cross_round_delta = document.get("cross_round_delta", cross_round_delta)
        if type(cross_round_delta) is not bool:
            raise ConfigError(f"{where} cross_round_delta must be a boolean")
        cross_round_delta_rounds = _cross_round_delta_rounds(
            f"{where} ", document.get("cross_round_delta_rounds", cross_round_delta_rounds)
        )
    return ModelConfig(
        base_url=base_url,
        model=model,
        api_key=api_key,
        timeout_s=_provider_number(document, where, "timeout_s", defaults.timeout_s),
        temperature=_provider_number(document, where, "temperature", defaults.temperature),
        max_output_tokens=_provider_integer(
            document, where, "max_output_tokens", defaults.max_output_tokens
        ),
        reasoning_effort=reasoning_effort,
        max_retries=_provider_integer(document, where, "max_retries", defaults.max_retries),
        retry_backoff_base_s=_provider_number(
            document, where, "retry_backoff_base_s", defaults.retry_backoff_base_s
        ),
        retry_backoff_max_s=_provider_number(
            document, where, "retry_backoff_max_s", defaults.retry_backoff_max_s
        ),
        api_key_env=api_key_env,
        provider_file=source,
        context_window_tokens=document.get("context_window_tokens"),
        context_output_reserve_tokens=document.get("context_output_reserve_tokens"),
        prompt_cache_key=prompt_cache_key,
        supports_tool_choice_none=supports_tool_choice_none,
        api_format=api_format,
        anthropic_version=anthropic_version,
        prompt_cache_ttl=prompt_cache_ttl,
        auth_mode=auth_mode,
        access_programs_cyber=access_programs_cyber,
        cross_round_delta=cross_round_delta,
        cross_round_delta_rounds=cross_round_delta_rounds,
        fallbacks=fallbacks,
        failover_cooldown_s=failover_cooldown_s,
    )


def _provider_fallbacks(
    document: Mapping[str, object],
    where: str,
    source: str,
    env: Mapping[str, str],
    *,
    allowed: bool,
) -> tuple[tuple[ModelConfig, ...], float]:
    """The `fallback_provider_files` chain (paths relative to `source`) and its cooldown."""
    if "fallback_provider_files" not in document:
        if "failover_cooldown_s" in document:
            raise ConfigError(f"{where} failover_cooldown_s requires fallback_provider_files")
        return (), FAILOVER_COOLDOWN_DEFAULT_S
    if not allowed:
        # One level only: no nested chains, so no cycles to detect.
        raise ConfigError(
            f"{where} is a fallback provider and must not declare fallback_provider_files"
        )
    entries = document["fallback_provider_files"]
    if (
        not isinstance(entries, list)
        or not 1 <= len(entries) <= FAILOVER_MAX_FALLBACKS
        or not all(isinstance(entry, str) and entry.strip() for entry in entries)
    ):
        raise ConfigError(
            f"{where} fallback_provider_files must be a list of 1 to "
            f"{FAILOVER_MAX_FALLBACKS} nonempty paths"
        )
    base = Path(source).parent
    paths = [os.path.normpath(base / entry) for entry in entries]
    resolved = [os.path.abspath(path) for path in paths]
    if len(set(resolved)) != len(resolved) or os.path.abspath(source) in resolved:
        raise ConfigError(
            f"{where} fallback_provider_files must name distinct files other than this one"
        )
    cooldown = _failover_cooldown(
        f"{where} ", document.get("failover_cooldown_s", FAILOVER_COOLDOWN_DEFAULT_S)
    )
    fallbacks = tuple(
        _load_provider(path, env, None, fallbacks_allowed=False) for path in paths
    )
    return fallbacks, cooldown


def _parse_claude_cli_config(
    document: Mapping[str, object], where: str, source: str
) -> ModelConfig:
    """provider-1 for the official Claude Code CLI: no endpoint, no key, no environment read.

    Authentication is the CLI's own `claude auth login` session, so `base_url` and
    `api_key_env` are refused instead of ignored: a file that names a key would suggest the
    key is used.
    """
    unknown = sorted(set(document) - _CLAUDE_CLI_REQUIRED - _CLAUDE_CLI_OPTIONAL)
    missing = sorted(_CLAUDE_CLI_REQUIRED - set(document))
    if missing or unknown:
        raise ConfigError(
            f"{where}: missing {missing}, unknown {unknown} "
            "(api_format 'claude_cli' uses the `claude auth login` session; it takes no "
            "base_url, api_key_env, temperature, max_output_tokens or prompt cache fields)"
        )
    if _provider_string(document, where, "schema_version") != "provider-1":
        raise ConfigError(f"{where} schema_version must be 'provider-1'")
    model = _provider_string(document, where, "model")
    if model.startswith("-") or any(char.isspace() for char in model):
        raise ConfigError(f"{where} model must be a Claude Code model name or alias")
    executable = ""
    if "executable" in document:
        executable = document["executable"]
        if not valid_cli_executable(executable):
            raise ConfigError(f"{where} executable must be a command name or an absolute path")
    reasoning_effort = ""
    if "reasoning" in document:
        reasoning = document["reasoning"]
        effort = reasoning.get("effort") if isinstance(reasoning, dict) else None
        if (
            not isinstance(reasoning, dict)
            or set(reasoning) != {"effort"}
            or not isinstance(effort, str)
            or (effort != "none" and effort not in CLAUDE_CLI_EFFORTS)
        ):
            raise ConfigError(
                f"{where} reasoning must contain only an effort of 'none' or one of "
                f"{sorted(CLAUDE_CLI_EFFORTS)}"
            )
        reasoning_effort = effort
    defaults = ModelConfig()
    return ModelConfig(
        base_url="",
        model=model,
        api_key="",
        timeout_s=_provider_number(document, where, "timeout_s", defaults.timeout_s),
        reasoning_effort=reasoning_effort,
        max_retries=_provider_integer(document, where, "max_retries", defaults.max_retries),
        retry_backoff_base_s=_provider_number(
            document, where, "retry_backoff_base_s", defaults.retry_backoff_base_s
        ),
        retry_backoff_max_s=_provider_number(
            document, where, "retry_backoff_max_s", defaults.retry_backoff_max_s
        ),
        api_key_env="",
        provider_file=source,
        context_window_tokens=document.get("context_window_tokens"),
        context_output_reserve_tokens=document.get("context_output_reserve_tokens"),
        api_format="claude_cli",
        cli_executable=executable,
    )


def _provider_string(document: Mapping[str, object], where: str, key: str) -> str:
    value = document.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} {key} must be a nonempty string")
    return value


def _provider_number(document: Mapping[str, object], where: str, key: str, default: float) -> float:
    if key not in document:
        return default
    return _bounded_number(f"{where} ", key, document[key])


def _provider_integer[T](
    document: Mapping[str, object], where: str, key: str, default: T
) -> int | T:
    if key not in document:
        return default
    return _bounded_integer(f"{where} ", key, document[key])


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
    if not math.isfinite(value):
        raise ConfigError(f"{key} must be a finite number, got {raw!r}")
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


def load_approvals(path: str | os.PathLike[str]) -> tuple[Approval, ...]:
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
    if not item["approval_ref"].strip():
        raise ConfigError(f"{where}: approval_ref must not be blank")
    max_calls = item.get("max_calls", 1)
    if not isinstance(max_calls, int) or isinstance(max_calls, bool) or max_calls < 1:
        raise ConfigError(f"{where}: max_calls must be an integer >= 1")
    expires_at = item.get("expires_at", "")
    if not isinstance(expires_at, str):
        raise ConfigError(f"{where}: expires_at must be a string")
    if expires_at:
        try:
            parsed = datetime.fromisoformat(expires_at)
        except ValueError as exc:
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
