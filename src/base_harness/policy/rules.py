"""도구 선언에 따라 URL·경로 범위를 검사한다."""

from pathlib import Path
from typing import Any

from base_harness.config import PolicyConfig
from base_harness.types import PolicyDecision, ToolSpec


def url_scope(
    spec: ToolSpec, arguments: dict[str, Any], config: PolicyConfig
) -> PolicyDecision | None:
    for name in spec.url_params:
        if name not in arguments:
            continue
        reason = config.url_scope_error(name, arguments[name])
        if reason is not None:
            return PolicyDecision.deny("url_scope", reason, "SCOPE_URL_DENIED")
    return None


def path_scope(
    spec: ToolSpec, arguments: dict[str, Any], config: PolicyConfig
) -> PolicyDecision | None:
    for name in spec.path_params:
        if name not in arguments:
            continue
        value = arguments[name]
        if not isinstance(value, str):
            return PolicyDecision.deny("path_scope", f"{name} must be a path string")
        path = Path(value).resolve()
        if not any(path.is_relative_to(Path(root).resolve()) for root in config.allowed_paths):
            return PolicyDecision.deny("path_scope", f"{name} is outside allowed_paths")
    return None
