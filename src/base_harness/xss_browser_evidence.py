"""Shared browser-request completeness rule for XSS evidence consumers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def browser_requests_complete(
    observation: Mapping[str, Any], *, baseline_required: bool = False
) -> bool:
    """Accept only zero blocks or matched passive font blocks in a proven probe.

    The reflected/DOM browser tool sets ``matched_passive_font_blocks`` only
    after comparing the exact blocked GET font requests in baseline and probe.
    Active resources remain disqualifying because aborting them can itself fire
    an error handler and create a false execution signal.
    """
    blocked = observation.get("blocked_requests")
    matched = observation.get("matched_passive_font_blocks", 0)
    if type(blocked) is not int or blocked < 0 or type(matched) is not int:
        return False
    if blocked == 0:
        return matched == 0
    return (
        baseline_required
        and observation.get("source_kind") == "browser_runtime"
        and observation.get("observation_kind") in {"reflected", "dom"}
        and matched == blocked
        and observation.get("probe_executed") is True
        and observation.get("reproduced_after_reload") is True
    )
