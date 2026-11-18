"""규칙을 순서대로 적용하고 검사 실패 시 실행을 거부한다."""

from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from typing import Any

from base_harness.config import PolicyConfig
from base_harness.types import PolicyDecision, ToolSpec

from .approvals import ApprovalLedger, ApprovalPrompt, PromptingApprovalLedger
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
        approval_prompt: ApprovalPrompt | None = None,
    ) -> None:
        approval_rule: Rule = (
            PromptingApprovalLedger(config.approvals, approval_prompt, clock=clock).check
            if approval_prompt is not None
            else ApprovalLedger(config.approvals, clock=clock).check
        )
        self._rules: tuple[tuple[str, Rule], ...] = (
            ("url_scope", partial(url_scope, config=config)),
            ("path_scope", partial(path_scope, config=config)),
            ("approval", approval_rule),
        )

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision:
        approval_ref = ""
        for name, rule in self._rules:
            try:
                decision = rule(spec, arguments)
            except Exception as exc:
                return PolicyDecision.deny(name, f"{type(exc).__name__}: {exc}")
            if decision is None:
                continue
            if not decision.allowed:
                return decision
            approval_ref = decision.approval_ref or approval_ref
        return PolicyDecision.allow(approval_ref=approval_ref)
