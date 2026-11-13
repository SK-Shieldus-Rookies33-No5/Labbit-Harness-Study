"""도구 선언에 따라 변경 권한과 URL·경로 범위를 검사한다."""

from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from base_harness.config import PolicyConfig
from base_harness.types import PolicyDecision, ToolSpec


def mutating(
    spec: ToolSpec, arguments: dict[str, Any], config: PolicyConfig
) -> PolicyDecision | None:
    if spec.mutating and not config.allow_mutating:
        return PolicyDecision.deny("mutating", "mutating tools are disabled")
    return None


def url_scope(
    spec: ToolSpec, arguments: dict[str, Any], config: PolicyConfig
) -> PolicyDecision | None:
    for name in spec.url_params:
        if name not in arguments:
            continue
        value = arguments[name]
        if not isinstance(value, str):
            return PolicyDecision.deny("url_scope", f"{name} must be a URL string")
        url = urlsplit(value)
        if url.scheme not in {"http", "https"} or not url.hostname:
            return PolicyDecision.deny("url_scope", f"{name} must use http or https with a host")
        if url.username is not None or url.password is not None:
            return PolicyDecision.deny("url_scope", f"{name} must not contain userinfo")
        port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
        matched = False
        for entry in config.allowed_hosts:
            # Brackets support IPv6 literals without confusing their colons with a port.
            allowed = urlsplit(f"//{entry}")
            if (
                allowed.hostname
                and allowed.hostname.lower() == url.hostname.lower()
                and (allowed.port is None or allowed.port == port)
            ):
                matched = True
                break
        if not matched:
            return PolicyDecision.deny("url_scope", f"host for {name} is outside allowed_hosts")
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
