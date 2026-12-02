"""Worker profile loading and skill path boundary tests."""

import json
from pathlib import Path

import pytest

from base_harness import worker_profiles
from base_harness.app import _profile_instructions
from base_harness.config import LoopLimits
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.planner.iterative import decision_schema
from base_harness.tools import ToolRegistry


@pytest.fixture
def roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    profiles = tmp_path / "profiles" / "workers"
    skills = tmp_path / "skills"
    profiles.mkdir(parents=True)
    skills.mkdir()
    monkeypatch.setattr(worker_profiles, "ROOT", tmp_path)
    return profiles, skills


def write_profile(profiles: Path, name: str, **changes: object) -> Path:
    data = {"schema_version": 1, "id": name, "allowed_tools": None, "skill_paths": []}
    data.update(changes)
    path = profiles / f"{name}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_profiles_rescan_and_narrow_tools(roots: tuple[Path, Path]) -> None:
    profiles, _ = roots
    assert worker_profiles.load_profiles() == {}
    path = write_profile(profiles, "limited", allowed_tools=["read"])
    assert worker_profiles.select_profile("limited").tools_for(("write", "read")) == ("read",)
    path.unlink()
    with pytest.raises(ValueError, match="unknown worker profile id"):
        worker_profiles.select_profile("limited")


def test_planners_share_tool_free_selection_cards():
    registry = ToolRegistry()
    task = Planner(ScriptedClient([]), registry)._schema()["properties"]["tasks"]["items"]
    intent = decision_schema(registry, LoopLimits(), 1)["properties"]["intents"]["items"]
    field = task["properties"]["profile_id"]
    assert field == intent["properties"]["profile_id"]
    cards = {c["id"]: c for c in field["x-available_profiles"]}
    assert "reporting_audit" not in field["enum"]
    assert {"document_summary", "document_comparison"} <= cards.keys()
    assert cards["document_summary"]["deliverable"] != cards["document_comparison"]["deliverable"]
    for name in cards:
        assert worker_profiles.select_profile(name).tools_for(("read_file",)) == ()


def test_file_download_profile_loads_skill_and_limits_tools():
    profile = worker_profiles.select_profile("file_download_proof")
    assert profile.tools_for(
        (
            "browser_login",
            "http_request",
            "file_download_find_candidates",
            "file_download_plan",
            "file_download_verify",
        )
    ) == (
        "http_request",
        "file_download_find_candidates",
        "file_download_plan",
        "file_download_verify",
    )
    (instructions,) = _profile_instructions(profile)
    assert "file_download_find_candidates" in instructions
    assert "file_download_plan" in instructions
    assert "file_download_verify" in instructions


def test_ordered_skills_are_cwd_independent(
    roots: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    profiles, skills = roots
    (skills / "one.md").write_text("first instruction", encoding="utf-8")
    (skills / "two.md").write_text("second instruction", encoding="utf-8")
    write_profile(profiles, "ordered", skill_paths=["one.md", "two.md"])
    monkeypatch.chdir(profiles)
    assert _profile_instructions(worker_profiles.select_profile("ordered")) == (
        "first instruction",
        "second instruction",
    )


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"schema_version": True}, "schema_version"),
        ({"allowed_tools": "read"}, "allowed_tools"),
        ({"skill_paths": ["missing.md"]}, "skill_paths\\[0\\].*missing.md"),
        ({"extra": 1}, "unknown.*extra"),
        ({"selection": {}}, "selection"),
        ({"prompt_layers": ["xss"]}, "prompt_layers.*base"),
        ({"prompt_layers": ["base", "nope"]}, "prompt_layers.*nope"),
        ({"prompt_layers": ["base", "base"]}, "prompt_layers.*duplicate"),
        ({"prompt_layers": "full"}, "prompt_layers.*legacy_full"),
        ({"prompt_layers": None}, "prompt_layers"),
        ({"prompt_layers": []}, "prompt_layers"),
        (
            {
                "allowed_tools": ["read"],
                "selection": dict.fromkeys(
                    ("purpose", "deliverable", "prerequisites", "not_for"), "text"
                ),
            },
            "selection",
        ),
    ],
)
def test_invalid_profile_fails(roots: tuple[Path, Path], change: dict, message: str) -> None:
    profiles, _ = roots
    write_profile(profiles, "bad", **change)
    with pytest.raises(ValueError, match=message):
        worker_profiles.load_profiles()


def test_duplicate_id_and_normalized_skill_path(roots: tuple[Path, Path]) -> None:
    profiles, skills = roots
    (skills / "one.md").write_text("instruction", encoding="utf-8")
    write_profile(profiles, "first", id="same")
    write_profile(profiles, "second", id="same")
    with pytest.raises(ValueError, match="duplicate id"):
        worker_profiles.load_profiles()
    (profiles / "second.json").unlink()
    write_profile(profiles, "first", skill_paths=["one.md", "./one.md"])
    with pytest.raises(ValueError, match="duplicate skill_paths"):
        worker_profiles.load_profiles()


def test_symlink_escape_rejected(roots: tuple[Path, Path], tmp_path: Path) -> None:
    profiles, skills = roots
    outside = tmp_path / "outside.md"
    outside.write_text("outside instruction", encoding="utf-8")
    (skills / "escape.md").symlink_to(outside)
    write_profile(profiles, "escape", skill_paths=["escape.md"])
    with pytest.raises(ValueError, match="skill_paths\\[0\\].*escape.md"):
        worker_profiles.load_profiles()


def test_prompt_layers_parse_canonically_and_default_to_legacy(roots: tuple[Path, Path]) -> None:
    profiles, _ = roots
    write_profile(profiles, "plain")
    write_profile(profiles, "legacy", prompt_layers="legacy_full")
    write_profile(profiles, "scoped", prompt_layers=["web_common", "base"])
    loaded = worker_profiles.load_profiles()
    assert loaded["plain"].prompt_layers is None
    assert loaded["legacy"].prompt_layers is None
    assert loaded["scoped"].prompt_layers == ("base", "web_common")


@pytest.mark.parametrize("profile_id", ["general", "reporting_audit"])
def test_reserved_profiles_reject_prompt_layer_lists(
    roots: tuple[Path, Path], profile_id: str
) -> None:
    profiles, _ = roots
    write_profile(profiles, profile_id, prompt_layers=["base"])
    with pytest.raises(ValueError, match="prompt_layers|reserved"):
        worker_profiles.load_profiles()


def test_general_may_state_legacy_full_explicitly(roots: tuple[Path, Path]) -> None:
    profiles, _ = roots
    write_profile(profiles, "general", prompt_layers="legacy_full")
    assert worker_profiles.load_profiles()["general"].prompt_layers is None


def test_snapshot_records_referenced_skill_hashes(roots: tuple[Path, Path]) -> None:
    profiles, skills = roots
    (skills / "one.md").write_text("first instruction", encoding="utf-8")
    write_profile(profiles, "ordered", skill_paths=["./one.md"])
    snapshot = worker_profiles.load_snapshot()
    assert "skills/one.md" in snapshot.prompt_assets
    assert "prompts/worker/system.md" in snapshot.prompt_assets
    assert _profile_instructions(snapshot.profiles["ordered"], snapshot) == ("first instruction",)
