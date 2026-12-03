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


def test_planners_share_selection_cards():
    registry = ToolRegistry()
    task = Planner(ScriptedClient([]), registry)._schema()["properties"]["tasks"]["items"]
    intent = decision_schema(registry, LoopLimits(), 1)["properties"]["intents"]["items"]
    field = task["properties"]["profile_id"]
    assert field == intent["properties"]["profile_id"]
    cards = {c["id"]: c for c in field["x-available_profiles"]}
    assert "reporting_audit" not in field["enum"]
    assert cards.keys() == set(field["enum"])
    assert cards["document_summary"]["deliverable"] != cards["document_comparison"]["deliverable"]
    for name in ("document_summary", "document_comparison", "capture_graph_review"):
        assert worker_profiles.select_profile(name).tools_for(("read_file",)) == ()
    assert "list only tools the profile allows" in field["description"]
    assert "A profile never grants HTTP approval." in field["description"]


def test_tool_using_profile_may_have_selection_card(roots: tuple[Path, Path]) -> None:
    profiles, _ = roots
    card = dict.fromkeys(("purpose", "deliverable", "prerequisites", "not_for"), "text")
    write_profile(profiles, "tooled", allowed_tools=["read"], selection=card)
    profile = worker_profiles.select_profile("tooled")
    assert profile.selection == worker_profiles.SelectionCard(**card)
    assert profile.allowed_tools == ("read",)
    # A card alone never makes a tool-using profile eligible for a text tool.
    tools = profiles.parent.parent / "text_tools"
    tools.mkdir()
    (tools / "t.json").write_text(json.dumps({
        "schema_version": 1, "id": "text_compare_documents",
        "description": "Compare two documents.", "operation": "line_diff",
        "options": {"context_lines": 3}, "input_max_chars": 8192,
        "eligible_profiles": ["tooled"],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="eligible profile"):
        worker_profiles.load_profiles()


def test_xss_proof_keeps_post_chain():
    from base_harness.xss_workflow import (
        _POST_FORM_REQUIRED,
        _POST_RAW_REQUIRED,
        _POST_STORED_REQUIRED,
    )

    profile = worker_profiles.select_profile("xss_proof")
    chain = _POST_FORM_REQUIRED | _POST_RAW_REQUIRED | _POST_STORED_REQUIRED
    assert profile.tools_for(tuple(sorted(chain))) == tuple(sorted(chain))
    assert {"http_extract", "report_finding"} <= set(profile.allowed_tools or ())
    assert profile.selection is not None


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


def test_xss_proof_profile_matches_planned_post_tools():
    profile = worker_profiles.select_profile("xss_proof")
    post = (
        "http_request", "http_send", "xss_send_marker_post", "xss_probe_plan",
        "xss_send_planned_post", "xss_browser_probe_post", "xss_verify_reflected",
    )
    assert profile.tools_for(post) == post
    assert not ({"xss_stored_get_write", "xss_canary_transfer", "xss_goal_navigation"}
                & set(profile.allowed_tools or ()))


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
                    ("purpose", "deliverable", "prerequisites", "not_for"), "x" * 321
                ),
            },
            "selection",
        ),
        (
            {
                "allowed_tools": ["read"],
                "selection": dict.fromkeys(("purpose", "deliverable", "prerequisites"), "t"),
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


def test_profile_disallowed_tool_is_rejected_not_dropped():
    from base_harness.planner import PlannerError
    from base_harness.types import ObjectiveSpec, ToolResult, ToolSpec

    registry = ToolRegistry()
    registry.register_all(
        ToolSpec(name, name, {"type": "object", "properties": {}},
                 lambda args, ctx: ToolResult("", "", "ok", ""))
        for name in ("http_request", "browser_login", "file_download_verify")
    )
    planner = Planner(ScriptedClient([]), registry)
    item = {
        "id": "dl", "profile_id": "file_download_proof", "intent": "verify download",
        "task": "verify download", "instructions": "verify one surface",
        "tools": ["http_request", "browser_login", "file_download_verify"],
        "max_steps": 5, "max_tool_calls": 5,
    }
    decision = {"action": "continue", "summary": "verify", "intents": [item]}
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(ObjectiveSpec("download"), json.dumps(decision))
    message = str(caught.value)
    assert "intent dl: tools not allowed by profile file_download_proof: browser_login." in message
    assert "allows only: http_request, http_extract" in message
    assert "use profile general" in message
    task = {k: v for k, v in item.items() if k != "intent"}
    with pytest.raises(PlannerError, match="task dl: tools not allowed by profile"):
        planner.parse("download", json.dumps({"tasks": [task]}))
    # Within the profile, or under general (allowed_tools=null), nothing is rejected.
    ok = {**item, "tools": ["http_request", "file_download_verify"]}
    parsed = planner.parse_decision(
        ObjectiveSpec("download"), json.dumps({**decision, "intents": [ok]})
    )
    assert parsed.intents[0].tools == ("http_request", "file_download_verify")
    general = {**item, "profile_id": "general"}
    assert planner.parse_decision(
        ObjectiveSpec("download"), json.dumps({**decision, "intents": [general]})
    ).intents[0].tools == tuple(item["tools"])
