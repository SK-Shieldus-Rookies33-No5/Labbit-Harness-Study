"""규칙을 순서대로 적용하고 검사 실패 시 실행을 거부한다."""

from typing import Any

from base_harness.config import PolicyConfig
from base_harness.types import PolicyDecision, ToolSpec

from .rules import mutating, path_scope, url_scope

RULES = (mutating, url_scope, path_scope)


class DefaultPolicyGuard:
    """첫 거부 결정을 반환하는 기본 정책 검사기."""

    def __init__(self, config: PolicyConfig) -> None:
        self.config = config

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision:
        for rule in RULES:
            try:
                decision = rule(spec, arguments, self.config)
            except Exception as exc:
                return PolicyDecision.deny(rule.__name__, f"{type(exc).__name__}: {exc}")
            if decision is not None and not decision.allowed:
                return decision
        return PolicyDecision.allow()
