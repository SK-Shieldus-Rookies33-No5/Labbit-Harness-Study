"""규칙을 순서대로 적용하고 검사 실패 시 실행을 거부한다."""

from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from threading import Lock
from typing import Any

from base_harness.config import Approval, PolicyConfig
from base_harness.types import PolicyDecision, ToolSpec

from .approvals import ApprovalLedger, approval_url_matches
from .rules import path_scope, url_scope

Rule = Callable[[ToolSpec, dict[str, Any]], PolicyDecision | None]


class DefaultPolicyGuard:
    """첫 거부 결정을 반환하는 기본 정책 검사기.

    규칙 순서가 의미를 가진다: 범위 규칙을 먼저 통과해야 승인 예산을 소비한다. 규칙을
    추가하려면 `_rules`에 한 줄을 넣는다.
    """

    def __init__(
        self,
        config: PolicyConfig,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        require_http_permissions: bool = False,
    ) -> None:
        self._clock = clock
        self._require_http_permissions = require_http_permissions
        self._http_permissions: tuple[Approval, ...] = ()
        self._permission_used: dict[str, int] = {}
        self._permission_lock = Lock()
        self._ledger = ApprovalLedger(config.approvals, clock=clock)
        self._rules: tuple[tuple[str, Rule], ...] = (
            ("url_scope", partial(url_scope, config=config)),
            ("path_scope", partial(path_scope, config=config)),
            ("approval", self._ledger.check),
        )

    def grant_approval(self, approval: Approval) -> None:
        self._ledger.grant(approval)
        self.grant_http_permission(approval)

    def grant_http_permission(self, permission: Approval) -> None:
        with self._permission_lock:
            self._http_permissions = (*self._http_permissions, permission)

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision:
        matching_permissions: tuple[Approval, ...] = ()
        approval_ref = ""
        for name, rule in self._rules:
            if (
                name == "approval"
                and self._require_http_permissions
                and spec.name in {"http_request", "http_send"}
            ):
                try:
                    method = str(arguments.get("method", "GET")).upper()
                    url = arguments.get("url", "")
                    if isinstance(url, str):
                        matching_permissions = tuple(
                            item
                            for item in self._http_permissions
                            if item.tool == spec.name
                            and item.method == method
                            and approval_url_matches(item.url, url)
                        )
                except Exception as exc:
                    return PolicyDecision.deny("permission", f"{type(exc).__name__}: {exc}")
                if not matching_permissions:
                    return PolicyDecision.deny(
                        "permission", "HTTP target and method need interactive approval"
                    )
            try:
                decision = rule(spec, arguments)
            except Exception as exc:
                return PolicyDecision.deny(name, f"{type(exc).__name__}: {exc}")
            if decision is None:
                continue
            if not decision.allowed:
                return decision
            approval_ref = decision.approval_ref or approval_ref
        if matching_permissions and not spec.mutating:
            try:
                return self._consume_read_permission(matching_permissions)
            except Exception as exc:
                return PolicyDecision.deny("permission", f"{type(exc).__name__}: {exc}")
        return PolicyDecision.allow(approval_ref=approval_ref)

    def _consume_read_permission(self, matching: tuple[Approval, ...]) -> PolicyDecision:
        with self._permission_lock:
            if any(item.expires_at for item in matching):
                now = self._clock()
                matching = tuple(
                    item
                    for item in matching
                    if not item.expires_at or datetime.fromisoformat(item.expires_at) > now
                )
                if not matching:
                    return PolicyDecision.deny("permission", "interactive approval expired")
            for item in matching:
                used = self._permission_used.get(item.approval_ref, 0)
                if used < item.max_calls:
                    self._permission_used[item.approval_ref] = used + 1
                    return PolicyDecision.allow(approval_ref=item.approval_ref)
            return PolicyDecision.deny("permission", "approved call budget exhausted")
