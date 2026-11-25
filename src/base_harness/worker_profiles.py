"""Load worker profiles and their ordered skill instructions from repository files."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from base_harness.types import REVIEW_PROFILE_ID

_SOURCE_ROOT = Path(__file__).resolve().parents[2]
ROOT = (
    _SOURCE_ROOT
    if (_SOURCE_ROOT / "profiles" / "workers").is_dir()
    else Path(__file__).resolve().parent / "_assets"
)
PROFILE_ROOT = ROOT / "profiles" / "workers"
SKILL_ROOT = ROOT / "skills"
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


@dataclass(frozen=True)
class SelectionCard:
    purpose: str
    deliverable: str
    prerequisites: str
    not_for: str


@dataclass(frozen=True)
class WorkerProfileDefinition:
    id: str
    allowed_tools: tuple[str, ...] | None
    skill_paths: tuple[str, ...]
    source: Path
    selection: SelectionCard | None = None

    def tools_for(self, task_tools: tuple[str, ...]) -> tuple[str, ...]:
        if self.allowed_tools is None:
            return task_tools
        return tuple(name for name in task_tools if name in self.allowed_tools)


def load_profiles() -> dict[str, WorkerProfileDefinition]:
    """Rescan files for every run so additions and removals take effect immediately."""
    profiles: dict[str, WorkerProfileDefinition] = {}
    for path in sorted(PROFILE_ROOT.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid worker profile {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"{path}: profile must be an object")
        required = {"schema_version", "id", "allowed_tools", "skill_paths"}
        unknown = set(data) - required - {"selection"}
        if required - set(data) or unknown:
            raise ValueError(
                f"{path}: missing {sorted(required - set(data))}, unknown {sorted(unknown)}"
            )
        profile_id = data["id"]
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ValueError(f"{path}: schema_version must be 1")
        if not isinstance(profile_id, str) or not _ID.fullmatch(profile_id):
            raise ValueError(f"{path}: invalid id {profile_id!r}")
        if profile_id == REVIEW_PROFILE_ID:
            raise ValueError(f"{path}: profile id reserved for private retrospective review")
        if profile_id in profiles:
            raise ValueError(
                f"{path}: duplicate id {profile_id!r} (also {profiles[profile_id].source})"
            )
        tools = data["allowed_tools"]
        if tools is not None and (
            not isinstance(tools, list)
            or any(not isinstance(x, str) or not x for x in tools)
            or len(set(tools)) != len(tools)
        ):
            raise ValueError(
                f"{path}: allowed_tools must be null or a list of unique nonempty strings"
            )
        paths = data["skill_paths"]
        if not isinstance(paths, list):
            raise ValueError(f"{path}: skill_paths must be a list")
        seen: set[Path] = set()
        for index, raw in enumerate(paths):
            if not isinstance(raw, str) or not raw or Path(raw).is_absolute():
                raise ValueError(f"{path}: skill_paths[{index}] {raw!r}: expected relative path")
            normalized = (SKILL_ROOT / raw).resolve()
            if normalized in seen:
                raise ValueError(f"{path}: duplicate skill_paths[{index}] {raw!r}")
            seen.add(normalized)
            if not normalized.is_relative_to(SKILL_ROOT.resolve()) or not normalized.is_file():
                raise ValueError(
                    f"{path}: skill_paths[{index}] {raw!r}: missing or outside skills root"
                )
        card = None
        if "selection" in data:
            item = data["selection"]
            if (
                tools != []
                or not isinstance(item, dict)
                or set(item) != {"purpose", "deliverable", "prerequisites", "not_for"}
                or any(
                    not isinstance(v, str) or not v.strip() or len(v) > 320 for v in item.values()
                )
            ):
                raise ValueError(
                    f"{path}: selection requires a tool-free profile and four short texts"
                )
            card = SelectionCard(**item)
        profiles[profile_id] = WorkerProfileDefinition(
            profile_id, None if tools is None else tuple(tools), tuple(paths), path, card
        )
    return profiles


def planner_profile_field() -> dict:
    profiles = load_profiles()
    return {
        "enum": sorted(profiles),
        "description": (
            "For work on supplied material, compare available_profiles by the requested "
            "deliverable. Choose a matching profile explicitly only if its prerequisites "
            "are supplied to the worker; explain the choice in the task instructions. "
            "Use tools=[] for the listed document profiles. If required material is missing, "
            "report that limitation. Choose general explicitly for general work."
        ),
        "x-available_profiles": [
            {"id": p.id, **asdict(p.selection)} for p in profiles.values() if p.selection
        ],
    }


def select_profile(profile_id: str) -> WorkerProfileDefinition:
    profiles = load_profiles()
    try:
        return profiles[profile_id]
    except KeyError as exc:
        raise ValueError(f"unknown worker profile id {profile_id!r}") from exc
