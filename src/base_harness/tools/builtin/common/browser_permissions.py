"""Grant browser loopback access only when the run policy includes a loopback host."""

from __future__ import annotations

import re
from ipaddress import ip_address
from typing import Any
from urllib.parse import parse_qs, urlsplit

from base_harness.config import PolicyConfig
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.types import ToolOutput, ToolSpec

_NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}\Z")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def grant_scoped_loopback_access(context: Any, policy: PolicyConfig, origin: str) -> None:
    """Permit the app origin to reach a policy-approved local companion service."""
    if any(
        (host := urlsplit(f"//{entry}").hostname) and _is_loopback(host)
        for entry in policy.allowed_hosts
    ):
        context.grant_permissions(["local-network-access"], origin=origin)


def valid_companion_status_url(url: str, policy: PolicyConfig) -> bool:
    """Accept one policy-scoped loopback status endpoint without query or fragment."""
    if not url:
        return True
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname and _is_loopback(parsed.hostname))
            and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment
            and policy.url_scope_error("companion_status_url", url) is None
        )
    except ValueError:
        return False


def route_companion_status(
    route: Any,
    status_url: str,
    policy: PolicyConfig,
    guard: DefaultPolicyGuard,
    worker_run_id: str,
) -> bool:
    """Handle only a nonce-bound local status GET or its browser CORS preflight."""
    if not status_url:
        return False
    request = route.request
    parsed = urlsplit(request.url)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    if base != status_url:
        return False
    allowed_query = parse_qs(parsed.query, strict_parsing=False)
    nonce = allowed_query.get("nonce", [])
    valid = (
        request.method in {"GET", "OPTIONS"}
        and set(allowed_query) == {"nonce"}
        and len(nonce) == 1 and bool(_NONCE.fullmatch(nonce[0]))
        and policy.url_scope_error("companion_status_url", request.url) is None
    )
    if not valid:
        route.abort()
        return True
    read_spec = ToolSpec(
        name="http_request", description="", parameters={},
        handler=lambda _args, _context: ToolOutput(""),
        url_params=("url",),
    )
    decision = guard.check(
        read_spec, {"method": request.method, "url": request.url},
        worker_run_id=worker_run_id,
    )
    if decision.allowed:
        route.continue_()
    else:
        route.abort()
    return True
