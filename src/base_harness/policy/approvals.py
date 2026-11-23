"""상태 변경 도구를 명시적 승인 기록으로만 허용하고 실행 횟수 예산을 관리한다."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.config import Approval
from base_harness.types import PolicyDecision, ToolSpec

RULE = "approval"


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    """실행 직전 사용자에게 보여줄 정확한 상태 변경 요청."""

    tool: str
    method: str
    url: str
    auth_context_id: str
    body_preview: str
    max_calls: int = 2  # 시험 1회와 같은 Method·URL의 복구 1회


ApprovalPrompt = Callable[[ApprovalRequest], bool]


def normalize_url(url: str) -> str:
    """승인 비교용 정규형: scheme://host:port/path. 쿼리와 프래그먼트는 뺀다."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port if parts.port is not None else {"http": 80, "https": 443}.get(scheme, 0)
    return f"{scheme}://{(parts.hostname or '').lower()}:{port}{parts.path or '/'}"


def approval_url_matches(pattern: str, url: str) -> bool:
    """Match only host and path wildcards; scheme and port retain exact semantics."""
    expected = urlsplit(normalize_url(pattern))
    actual = urlsplit(normalize_url(url))
    if expected.scheme != actual.scheme or expected.port != actual.port:
        return False

    def matches(glob: str, value: str) -> bool:
        return re.fullmatch(re.escape(glob).replace(r"\*", ".*"), value) is not None

    return matches(expected.hostname or "", actual.hostname or "") and matches(
        expected.path or "/", actual.path or "/"
    )


class ApprovalLedger:
    """승인 기록과 남은 호출 횟수. 하네스 인스턴스 하나가 실행들에 걸쳐 공유한다.

    허용할 때마다 예산을 1 소비한다. 요청이 타임아웃으로 끝나 처리 여부를 모르는 경우에도
    소비한 횟수는 돌려주지 않는다(자동 재시도 방지).
    """

    def __init__(
        self,
        approvals: tuple[Approval, ...],
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._approvals = approvals
        self._used: dict[str, int] = {}
        self._clock = clock
        self._lock = Lock()

    def grant(self, approval: Approval) -> None:
        """Add an approval accepted during this run."""
        with self._lock:
            self._approvals = (*self._approvals, approval)

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision | None:
        """상태 변경 도구가 아니면 의견 없음(None). 맞는 기록이 없으면 거부한다."""
        if not spec.mutating:
            return None
        method = str(arguments.get("method", "")).upper()
        raw_url = arguments.get(spec.url_params[0], "") if spec.url_params else ""
        url = normalize_url(raw_url) if isinstance(raw_url, str) and raw_url else ""
        matches = [
            a
            for a in self._approvals
            if a.tool == spec.name
            and a.method == method
            and (approval_url_matches(a.url, url) if a.url else not url)
        ]
        if not matches:
            return PolicyDecision.deny(
                RULE,
                f"state-changing call {method} {url or spec.name} has no approval record; "
                "do not retry — report that approval is required",
            )
        with self._lock:
            now = self._clock()
            reasons: list[str] = []
            for approval in matches:
                if approval.expires_at and datetime.fromisoformat(approval.expires_at) <= now:
                    reasons.append(f"{approval.approval_ref} expired")
                elif self._used.get(approval.approval_ref, 0) >= approval.max_calls:
                    reasons.append(f"{approval.approval_ref} call budget exhausted")
                else:
                    self._used[approval.approval_ref] = self._used.get(approval.approval_ref, 0) + 1
                    return PolicyDecision.allow(approval_ref=approval.approval_ref)
            return PolicyDecision.deny(RULE, "; ".join(reasons))


class PromptingApprovalLedger:
    """정적 승인에 없던 구체적인 호출을 실행 직전에 사용자에게 묻는다."""

    def __init__(
        self,
        approvals: tuple[Approval, ...],
        prompt: ApprovalPrompt,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._static = ApprovalLedger(approvals, clock=clock)
        self._prompt = prompt
        self._remaining: dict[tuple[str, str, str], int] = {}
        self._references: dict[tuple[str, str, str], str] = {}
        self._declined: set[tuple[str, str, str]] = set()
        self._sequence = 0
        self._lock = Lock()

    def grant(self, approval: Approval) -> None:
        self._static.grant(approval)

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision | None:
        decision = self._static.check(spec, arguments)
        if decision is None or decision.allowed:
            return decision
        with self._lock:
            method = str(arguments.get("method", "")).upper()
            raw_url = arguments.get(spec.url_params[0], "") if spec.url_params else ""
            url = normalize_url(raw_url) if isinstance(raw_url, str) and raw_url else ""
            key = (spec.name, method, url)
            if method == "DELETE":
                return PolicyDecision.deny(RULE, "interactive approval never permits DELETE")
            if key in self._declined:
                return PolicyDecision.deny(RULE, "user previously declined this exact write call")
            if self._remaining.get(key, 0) > 0:
                self._remaining[key] -= 1
                return PolicyDecision.allow(approval_ref=self._references[key])
            request = ApprovalRequest(
                tool=spec.name,
                method=method,
                url=url,
                auth_context_id=str(arguments.get("auth_context_id", "")),
                body_preview=str(arguments.get("body", ""))[:1000],
            )
            try:
                allowed = self._prompt(request)
            except Exception as exc:
                return PolicyDecision.deny(
                    RULE, f"interactive approval prompt failed: {type(exc).__name__}: {exc}"
                )
            if not allowed:
                self._declined.add(key)
                return PolicyDecision.deny(RULE, "user declined this exact write call")
            self._sequence += 1
            reference = f"INTERACTIVE-WRITE-{self._sequence}"
            self._references[key] = reference
            self._remaining[key] = request.max_calls - 1
            return PolicyDecision.allow(approval_ref=reference)
