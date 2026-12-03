"""Single-source-of-truth checks across profiles, tools, prompts and skills (Track C5)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from base_harness import worker_profiles
from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.planner.iterative import decision_schema, permission_tools_text
from base_harness.prompts import load_prompt
from base_harness.tools import ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    INTERACTIVE_HTTP_GUARD_TOOLS,
    MUTATING_PERMISSION_TOOLS,
    PERMISSION_REQUEST_TOOLS,
    ToolSpec,
)
from base_harness.xss_workflow import (
    _POST_FORM_REQUIRED,
    _POST_RAW_REQUIRED,
    _POST_STORED_REQUIRED,
    _REQUIRED_TOOLS,
    _VERIFIERS,
)

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "base_harness"
# (profile, tool) pairs a skill names only to say the tool is not used for that work.
_SKILL_MENTION_EXCEPTIONS = {
    ("sqli_exposure", "sqli_review_captures"),  # "reads only the current worker's captures"
    # Operator-configured private scan that _task_tooling attaches only to sqli_proof.
    ("sqli_proof", "sqlmap_sqli_scan"),
    ("xss_proof", "xss_browser_fixture"),  # offline synthetic fixture, never target evidence
}
_TOOL_TOKEN = re.compile(r"\b(?:xss|http|bola)_[a-z0-9_]*[a-z0-9]\b")


def _builtin_specs() -> list[ToolSpec]:
    """Default tools with every optional suite that needs no live service switched on."""
    policy = PolicyConfig(allowed_hosts=("site.test",))
    return default_tools(
        TransactionStore(), ToolLimits(), auth_store=AuthContextStore(),
        browser_login_policy=policy, xss_live_browser=True, xss_browser_policy=policy,
        xss_browser_observer=lambda *args, **kwargs: None,
    )


def _declared_tool_names() -> set[str]:
    """Literal names of app-assembled tools (BOLA preview/seed suites built per run)."""
    names: set[str] = set()
    for path in (*sorted((SRC / "tools").rglob("*.py")), SRC / "app.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = getattr(node.func, "id", getattr(node.func, "attr", None))
            if func not in {"ToolSpec", "replace"}:
                continue
            value = next((k.value for k in node.keywords if k.arg == "name"), None)
            if value is None and func == "ToolSpec" and node.args:
                value = node.args[0]
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                names.add(value.value)
    return names


@pytest.fixture(scope="module")
def registered() -> frozenset[str]:
    return frozenset({spec.name for spec in _builtin_specs()} | _declared_tool_names())


@pytest.fixture(scope="module")
def snapshot() -> worker_profiles.CapabilitySnapshot:
    return worker_profiles.load_snapshot()


# C5-1
def test_profile_allowed_tools_are_registered_names(snapshot, registered):
    for profile in snapshot.profiles.values():
        unknown = set(profile.allowed_tools or ()) - registered
        assert not unknown, f"{profile.id}: unregistered tools {sorted(unknown)}"


# C5-2
def test_profile_tools_cover_workflow_requirements(snapshot):
    allowed = set(snapshot.profiles["xss_proof"].allowed_tools or ())
    for required in (
        _REQUIRED_TOOLS | _VERIFIERS, _POST_FORM_REQUIRED, _POST_RAW_REQUIRED,
        _POST_STORED_REQUIRED,
    ):
        assert required <= allowed, sorted(required - allowed)


# C5-3
def test_permission_tool_names_single_source(registered, snapshot):
    expected = {
        "http_request", "http_send", "bola_send_normal_post_preview",
        "xss_send_marker_post", "xss_send_planned_post", "xss_browser_probe_post",
        "browser_login",
    }
    assert set(PERMISSION_REQUEST_TOOLS) == expected
    assert registered >= PERMISSION_REQUEST_TOOLS
    guard_tools, mutating_tools = INTERACTIVE_HTTP_GUARD_TOOLS, MUTATING_PERMISSION_TOOLS
    assert guard_tools == PERMISSION_REQUEST_TOOLS - {"browser_login"}
    assert mutating_tools == PERMISSION_REQUEST_TOOLS - {"http_request"}
    # Schema enum derives from the constant (intersected with the catalog).
    catalog = ToolRegistry()
    catalog.register_all(
        ToolSpec(name, name, {"type": "object"}, lambda args, ctx: None)
        for name in sorted(PERMISSION_REQUEST_TOOLS | {"read_file"})
    )
    enum = decision_schema(catalog, LoopLimits(), 1, snapshot)["properties"][
        "permission_requests"]["items"]["properties"]["tool"]["enum"]
    assert set(enum) == PERMISSION_REQUEST_TOOLS
    # Guard and grant branches reference the derived constants, not inline name sets.
    guard = (SRC / "policy" / "guard.py").read_text(encoding="utf-8")
    app = (SRC / "app.py").read_text(encoding="utf-8")
    assert "spec.name in INTERACTIVE_HTTP_GUARD_TOOLS" in guard
    assert "approval.tool in MUTATING_PERMISSION_TOOLS" in app
    # The planner prose is generated from the same constant.
    raw = (ROOT / "prompts" / "planner" / "iterative_system.md").read_text(encoding="utf-8")
    assert "Permission requests are only for {{permission_tools}}." in raw
    assert "xss_send_marker_post, xss_send_planned_post" not in raw
    text = permission_tools_text()
    assert all(name in text for name in PERMISSION_REQUEST_TOOLS)
    assert text == ", ".join(sorted(PERMISSION_REQUEST_TOOLS)[:-1]) + ", and " + max(
        PERMISSION_REQUEST_TOOLS
    )


# C5-4
def test_selection_cards_cover_security_profiles(snapshot):
    for profile in snapshot.profiles.values():
        if profile.id != "general" and profile.allowed_tools == ():
            assert profile.selection is not None, profile.id  # document profiles keep cards
        if profile.id == "general" or profile.allowed_tools:
            card = profile.selection
            assert card is not None, profile.id
            for field in ("purpose", "deliverable", "prerequisites", "not_for"):
                value = getattr(card, field)
                assert value.strip() and len(value) <= 200, (profile.id, field, len(value))
    field = worker_profiles.planner_profile_field(snapshot)
    assert {card["id"] for card in field["x-available_profiles"]} == set(snapshot.profiles)


# C5-5
def test_planner_prompts_do_not_hardcode_profile_selection():
    pattern = re.compile(r'profile_id\s*=\s*"')
    for path in sorted((ROOT / "prompts" / "planner").glob("*.md")):
        assert not pattern.search(path.read_text(encoding="utf-8")), path.name


# C5-6
def test_tool_descriptions_reference_existing_tools(registered):
    sources = {
        f"prompts/tools/{path.parent.name}": path.read_text(encoding="utf-8")
        for path in sorted((ROOT / "prompts" / "tools").glob("*/description.md"))
    }
    sources.update({f"spec:{spec.name}": spec.description for spec in _builtin_specs()})
    for origin, text in sources.items():
        unknown = set(_TOOL_TOKEN.findall(text)) - registered
        assert not unknown, f"{origin}: mentions unknown tools {sorted(unknown)}"


# C5-7
def test_skill_tool_mentions_subset_of_profile(snapshot, registered):
    skill_root = ROOT / "skills"
    for profile in snapshot.profiles.values():
        if profile.allowed_tools is None:
            continue
        for raw in profile.skill_paths:
            text = (skill_root / raw).read_text(encoding="utf-8")
            mentioned = set(re.findall(r"`([a-z][a-z0-9_]*)`", text)) & registered
            # Verifier skills name report_finding only to forbid duplicating a verdict.
            mentioned.discard("report_finding")
            missing = {
                name for name in mentioned - set(profile.allowed_tools)
                if (profile.id, name) not in _SKILL_MENTION_EXCEPTIONS
            }
            assert not missing, f"{profile.id} skill {raw}: tools outside profile {sorted(missing)}"


def test_iterative_system_prompt_renders_permission_tools():
    rendered = load_prompt(
        "planner/iterative_system.md",
        permission_tools=permission_tools_text(), planner_instruction="",
        required_work_terminal="", required_work_decision="",
        domain_procedures="", schema="{}", worker_tool_catalog="[]",
    )
    assert f"Permission requests are only for {permission_tools_text()}." in rendered
