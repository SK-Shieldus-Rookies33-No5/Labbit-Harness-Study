"""Lineage-only capability overlay for browser E2E session reuse (Iteration 17).

Pure functions over a `CapabilitySnapshot`. They decide which profiles *hold* the
session-mode sibling tools; who may *use* `auth_context_id` on the shared
`browser_e2e_flow` spec is decided at execution time by the host-side worker binding in
`tools.browser_session.BrowserSessions`.

Legacy (non-lineage) runs never call the overlay: their snapshot, digest and registry are
unchanged (RFC v6 invariant I1).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import replace
from types import MappingProxyType

from base_harness.types import CONTEXT_MODE_INTENT_LINEAGE
from base_harness.worker_profiles import CapabilitySnapshot, effective_tools

SESSION_SIBLINGS: Mapping[str, str] = MappingProxyType({
    "browser_e2e_discover": "browser_e2e_session_discover",
    "browser_e2e_probe": "browser_e2e_session_probe",
})
SESSION_FLOW_TOOL = "browser_e2e_flow"
# Every tool name whose calls can carry `auth_context_id` in a session-reuse run.
SESSION_TOOL_NAMES = frozenset({*SESSION_SIBLINGS.values(), SESSION_FLOW_TOOL})
# Closed set: the shipped owners of both base tools (profiles/workers/*.json). A new owner is
# added here deliberately; tests/test_lineage_capabilities.py pins the set to the files.
SESSION_ELIGIBLE_PROFILES = frozenset({"bola_idor", "general"})
_OVERLAY_TAG = "lineage-overlay-1"


def _explicit(snapshot: CapabilitySnapshot, profile_id: str, tool: str) -> bool:
    profile = snapshot.profiles.get(profile_id)
    return (
        profile is not None and profile.allowed_tools is not None
        and tool in profile.allowed_tools
    )


def session_reuse_enabled(
    *,
    context_mode: str,
    effective_proxy: bool,
    custom_tools: bool,
    scan_selected: bool,
    planner_tools: Iterable[str],
    auth_store_present: bool,
    snapshot: CapabilitySnapshot,
) -> bool:
    """Run-level switch: True only for a direct lineage run of shipped, restricted profiles."""
    if (
        context_mode != CONTEXT_MODE_INTENT_LINEAGE
        or effective_proxy or custom_tools or scan_selected
        or tuple(planner_tools) or not auth_store_present
    ):
        return False
    if any(profile.allowed_tools is None for profile in snapshot.profiles.values()):
        return False
    return any(
        profile_id in SESSION_ELIGIBLE_PROFILES
        and not snapshot.profiles[profile_id].private_tools
        and any(_explicit(snapshot, profile_id, base) for base in SESSION_SIBLINGS)
        for profile_id in snapshot.profiles
    )


def lineage_overlay(snapshot: CapabilitySnapshot) -> CapabilitySnapshot:
    """Append each sibling to an eligible profile that explicitly lists its base tool.

    Append-only and idempotent. Nothing appended returns the same object (same digest);
    otherwise the digest is derived from the old one and the canonical grants.
    """
    grants: dict[str, list[str]] = {}
    profiles = dict(snapshot.profiles)
    for profile_id, profile in snapshot.profiles.items():
        if (
            profile_id not in SESSION_ELIGIBLE_PROFILES
            or profile.allowed_tools is None or profile.private_tools
        ):
            continue
        added = [
            sibling for base, sibling in SESSION_SIBLINGS.items()
            if base in profile.allowed_tools and sibling not in profile.allowed_tools
        ]
        if added:
            grants[profile_id] = added
            profiles[profile_id] = replace(
                profile, allowed_tools=(*profile.allowed_tools, *added),
            )
    if not grants:
        return snapshot
    canonical = json.dumps(grants, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(
        f"{snapshot.digest}\0{_OVERLAY_TAG}\0{canonical}".encode()
    ).hexdigest()
    return replace(snapshot, profiles=MappingProxyType(profiles), digest=digest)


def session_eligible_profiles(snapshot: CapabilitySnapshot) -> dict[str, frozenset[str]]:
    """Per session-capable tool name: the profiles whose workers may use session mode.

    A profile qualifies only when it is in the closed set and its explicit tool list holds
    the base tool (`browser_e2e_flow` for flow, the base of each sibling for the sibling).
    """
    eligible = sorted(
        profile_id for profile_id in snapshot.profiles
        if profile_id in SESSION_ELIGIBLE_PROFILES
        and not snapshot.profiles[profile_id].private_tools
    )
    result = {
        SESSION_FLOW_TOOL: frozenset(
            pid for pid in eligible if _explicit(snapshot, pid, SESSION_FLOW_TOOL)
        ),
    }
    for base, sibling in SESSION_SIBLINGS.items():
        result[sibling] = frozenset(pid for pid in eligible if _explicit(snapshot, pid, base))
    return result


def assert_session_boundary(snapshot: CapabilitySnapshot, registry_names: Iterable[str]) -> None:
    """Build-time post-condition; raises ValueError (no engine, no run) when violated."""
    names = tuple(registry_names)
    siblings = set(SESSION_SIBLINGS.values())
    registered = siblings.intersection(names)
    if not registered:
        return
    for profile_id, profile in snapshot.profiles.items():
        if profile.allowed_tools is None:
            raise ValueError(
                f"session sibling tools registered while profile {profile_id!r} is unrestricted"
            )
        received = siblings.intersection(effective_tools(profile, (), names))
        if not received:
            continue
        if profile_id not in SESSION_ELIGIBLE_PROFILES:
            raise ValueError(f"profile {profile_id!r} is not eligible for session sibling tools")
        for base, sibling in SESSION_SIBLINGS.items():
            if sibling in received and base not in profile.allowed_tools:
                raise ValueError(
                    f"profile {profile_id!r} holds {sibling} without its base tool {base}"
                )
