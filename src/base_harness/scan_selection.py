"""Run-scoped selection of the four vulnerability scan families."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from types import MappingProxyType
from typing import Any

from base_harness.worker_profiles import CapabilitySnapshot

SCAN_PROFILE_IDS = (
    "xss_proof",
    "sqli_proof",
    "bola_idor",
    "file_download_proof",
)
_SQLI_SUPPORT_PROFILE = "sqli_exposure"
_LABELS = {
    "xss_proof": "XSS",
    "sqli_proof": "SQL injection",
    "bola_idor": "BOLA/IDOR",
    "file_download_proof": "file download",
}


def validate_scan_profiles(value: Any) -> tuple[str, ...]:
    """Reject empty, repeated, or unsupported selections before a run can start."""
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= len(SCAN_PROFILE_IDS):
        raise ValueError("must select one to four scan profiles")
    if any(type(item) is not str or item not in SCAN_PROFILE_IDS for item in value):
        raise ValueError("contains an unsupported scan profile")
    if len(set(value)) != len(value):
        raise ValueError("contains duplicate scan profiles")
    return tuple(value)


def encode_scan_profiles(selected: Sequence[str]) -> str:
    return ",".join(validate_scan_profiles(selected))


def decode_scan_profiles(value: str) -> tuple[str, ...]:
    if type(value) is not str:
        raise ValueError("scan profiles metadata must be a string")
    return validate_scan_profiles(value.split(","))


def is_category_scan_tool(profile_id: str, tool_name: str) -> bool:
    if tool_name.endswith(("_plan", "_summary")):
        return False
    if profile_id == "xss_proof":
        return tool_name.startswith("xss_")
    if profile_id == "sqli_proof":
        return tool_name.startswith(("sqli_", "blind_sqli_", "sqlmap_"))
    if profile_id == "bola_idor":
        return tool_name == "api_inventory" or tool_name.startswith("bola_")
    if profile_id == "file_download_proof":
        return tool_name.startswith("file_download_")
    return False


def scoped_snapshot(
    snapshot: CapabilitySnapshot, selected: Sequence[str]
) -> CapabilitySnapshot:
    """Give both planner and workers only the selected specialist capabilities."""
    profiles = validate_scan_profiles(selected)
    allowed = set(profiles)
    if "sqli_proof" in allowed:
        allowed.add(_SQLI_SUPPORT_PROFILE)
    missing = allowed - snapshot.profiles.keys()
    if missing:
        raise ValueError(f"missing scan worker profiles: {', '.join(sorted(missing))}")
    digest = hashlib.sha256(
        (snapshot.digest + "\0" + ",".join(sorted(allowed))).encode("utf-8")
    ).hexdigest()
    return CapabilitySnapshot(
        MappingProxyType({key: value for key, value in snapshot.profiles.items() if key in allowed}),
        MappingProxyType({
            key: value for key, value in snapshot.tools.items()
            if allowed.intersection(value.eligible_profiles)
        }),
        digest,
    )


def selected_objective(objective: str, selected: tuple[str, ...] | None) -> str:
    if selected is None:
        return objective
    labels = ", ".join(_LABELS[profile] for profile in selected)
    return (
        f"{objective}\n\nScan only these selected vulnerability categories: {labels}. "
        "Run at least one category-specific scan tool for each selected category; "
        "do not plan other categories. "
        "If a selected category cannot be assessed, report that limitation and stop incomplete."
    )
