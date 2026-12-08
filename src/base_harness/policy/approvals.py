"""상태 변경 도구를 명시적 승인 기록으로만 허용하고 실행 횟수 예산을 관리한다."""

import re
from collections.abc import Callable
from datetime import UTC, datetime
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from base_harness.config import Approval
from base_harness.types import BROWSER_E2E_PERMISSION_TOOLS, PolicyDecision, ToolSpec

RULE = "approval"


def normalize_url(url: str) -> str:
    """승인 비교용 정규형: scheme://host:port/path. 쿼리와 프래그먼트는 뺀다."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = parts.hostname
    if not host or any(char.isspace() for char in host):
        raise ValueError("invalid approval URL host")
    authority = parts.netloc.rsplit("@", 1)[-1]
    if "[" in authority:
        suffix = authority.partition("]")[2]
        if not authority.startswith("[") or (suffix and not suffix.startswith(":")):
            raise ValueError("invalid approval URL host")
        host = f"[{host}]"
    port = parts.port
    if port is None:
        port = {"http": 80, "https": 443}.get(scheme, 0)
    return f"{scheme}://{host.lower()}:{port}{parts.path or '/'}"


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


def exact_post_preview_url_matches(approved: str, actual: str) -> bool:
    """The reviewed POST preview binds its full URL, including raw query bytes."""
    return approved == actual and "*" not in approved


def is_exact_query_post_approval(approval: Approval) -> bool:
    """Identify an operator-reviewed, one-call POST approval for a raw query URL."""
    return approval.approval_ref.startswith("RUN-POST-EXACT-")


def interactive_permission_url_matches(
    approval: Approval, tool_name: str, actual_url: str,
) -> bool:
    """Query-bearing interactive POSTs need their own reviewed raw URL.

    An http_request GET approval covers its scheme, host and path; the query may vary.
    """
    if tool_name == "bola_send_normal_post_preview" or tool_name in BROWSER_E2E_PERMISSION_TOOLS:
        return exact_post_preview_url_matches(approval.url, actual_url)
    if tool_name == "http_send" and urlsplit(actual_url).query:
        return (
            is_exact_query_post_approval(approval)
            and exact_post_preview_url_matches(approval.url, actual_url)
        )
    return approval_url_matches(approval.url, actual_url)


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
        # Configured approvals are never revoked; only those added through grant() are.
        self._configured_count = len(approvals)
        self._used: dict[str, int] = {}
        self._clock = clock
        self._lock = Lock()

    def grant(self, approval: Approval) -> None:
        """Add an approval accepted during this run."""
        with self._lock:
            self._approvals = (*self._approvals, approval)

    def revoke(self, approval_ref: str) -> tuple[int, int]:
        """Remove an approval granted during this run, in one acquisition of the lock that
        `check` spends under, and read its final usage: (max_calls removed, used)."""
        with self._lock:
            configured = self._approvals[:self._configured_count]
            granted = self._approvals[self._configured_count:]
            removed = tuple(item for item in granted if item.approval_ref == approval_ref)
            if not removed:
                return 0, 0
            self._approvals = (
                *configured, *(item for item in granted if item.approval_ref != approval_ref),
            )
            return sum(item.max_calls for item in removed), self._used.get(approval_ref, 0)

    def has_available(
        self, tool: str, method: str, url: str,
        *, allowed_refs: frozenset[str] | None = None,
    ) -> bool:
        """Inspect a scoped, unspent approval without spending it."""
        with self._lock:
            now = self._clock()
            return any(
                item.tool == tool
                and (allowed_refs is None or item.approval_ref in allowed_refs)
                and item.method == method
                and "*" not in item.url
                and (
                    exact_post_preview_url_matches(item.url, url)
                    if is_exact_query_post_approval(item)
                    or tool in BROWSER_E2E_PERMISSION_TOOLS
                    else approval_url_matches(item.url, url)
                )
                and (not item.expires_at or datetime.fromisoformat(item.expires_at) > now)
                and self._used.get(item.approval_ref, 0) < item.max_calls
                for item in self._approvals
            )

    def check(
        self, spec: ToolSpec, arguments: dict[str, Any], *,
        allowed_refs: frozenset[str] | None = None,
    ) -> PolicyDecision | None:
        """상태 변경 도구가 아니면 의견 없음(None). 맞는 기록이 없으면 거부한다."""
        if not spec.mutating:
            return None
        method = str(arguments.get("method", "")).upper()
        raw_url = arguments.get(spec.url_params[0], "") if spec.url_params else ""
        url = normalize_url(raw_url) if isinstance(raw_url, str) and raw_url else ""
        exact_query_scope = (
            spec.name in {"http_send", "http_proxy"}
            and isinstance(raw_url, str)
            and bool(urlsplit(raw_url).query)
            and any(
                approval.tool == spec.name
                and approval.method == method
                and is_exact_query_post_approval(approval)
                and approval_url_matches(approval.url, raw_url)
                for approval in self._approvals
            )
        )
        matches = [
            a
            for a in self._approvals
            if allowed_refs is None or a.approval_ref in allowed_refs
            if a.tool == spec.name
            and a.method == method
            and (not exact_query_scope or is_exact_query_post_approval(a))
            and (
                exact_post_preview_url_matches(a.url, raw_url)
                if (
                    spec.name == "bola_send_normal_post_preview"
                    # Browser E2E grants bind the exact approved URL: no wildcard, no
                    # prefix and no query/port normalisation slack.
                    or spec.name in BROWSER_E2E_PERMISSION_TOOLS
                    or (spec.name == "http_proxy" and a.approval_ref.startswith("BOLA-POST-"))
                    or is_exact_query_post_approval(a)
                )
                else approval_url_matches(a.url, url) if a.url else not url
            )
        ]
        if not matches:
            return PolicyDecision.deny(
                RULE,
                f"state-changing call {method} {url or spec.name} has no approval record; "
                "do not retry — report that approval is required",
                "APPROVAL_RECORD_MISSING",
            )
        with self._lock:
            # Liveness at the spend: a candidate withdrawn after `matches` was built is skipped.
            live = {item.approval_ref for item in self._approvals}
            now = self._clock()
            reasons: list[str] = []
            exhausted = False
            any_live = False
            for approval in matches:
                if approval.approval_ref not in live:
                    continue
                any_live = True
                if approval.expires_at and datetime.fromisoformat(approval.expires_at) <= now:
                    reasons.append(f"{approval.approval_ref} expired")
                elif self._used.get(approval.approval_ref, 0) >= approval.max_calls:
                    reasons.append(f"{approval.approval_ref} call budget exhausted")
                    exhausted = True
                else:
                    used = self._used.get(approval.approval_ref, 0) + 1
                    self._used[approval.approval_ref] = used
                    return PolicyDecision.allow(
                        approval_ref=approval.approval_ref,
                        approval_remaining=max(0, approval.max_calls - used),
                    )
            if not any_live:
                return PolicyDecision.deny(
                    RULE,
                    f"state-changing call {method} {url or spec.name} has no approval record; "
                    "do not retry — report that approval is required",
                    "APPROVAL_RECORD_MISSING",
                )
            return PolicyDecision.deny(
                RULE,
                "; ".join(reasons) + "; do not retry",
                "PERMISSION_BUDGET_EXHAUSTED" if exhausted else "PERMISSION_EXPIRED",
            )
