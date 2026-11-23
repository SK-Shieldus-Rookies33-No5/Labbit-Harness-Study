"""Grant browser loopback access only when the run policy includes a loopback host."""

from __future__ import annotations

from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

from base_harness.config import PolicyConfig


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
