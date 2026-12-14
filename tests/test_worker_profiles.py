"""Worker profile loading and skill path boundary tests."""

import json
from pathlib import Path

import pytest
from test_planner_worker_tool_catalog import _default_registry, _wide_registry

from base_harness import worker_profiles
from base_harness.app import _profile_instructions
from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.planner.iterative import build_decision_messages, compute_budgets, decision_schema
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import ToolRegistry
from base_harness.tools.executor import DefaultToolExecutor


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
    iterative = intent["properties"]["profile_id"]
    # A planner without a run-level selection sees the default catalog (Iter67: no opt-in
    # comparison arm such as sandbox_only).
    snapshot = worker_profiles.load_default_snapshot()
    assert "sandbox_only" not in snapshot.profiles
    # The one-shot field is the shared field itself; the iterative field adds what each
    # profile's worker has in this run to the same cards (and a note saying so).
    assert field == worker_profiles.planner_profile_field(snapshot)
    varying = ("description", "x-available_profiles")
    assert {k: v for k, v in iterative.items() if k not in varying} == {
        k: v for k, v in field.items() if k not in varying
    }
    bare_cards = [
        {k: v for k, v in card.items() if k != "tools"}
        for card in iterative["x-available_profiles"]
    ]
    assert bare_cards == field["x-available_profiles"]
    assert all("tools" in c for c in iterative["x-available_profiles"])
    assert all("tools" not in c for c in field["x-available_profiles"])
    assert iterative["description"].startswith(field["description"])
    assert "you do not select them" in iterative["description"]
    cards = {c["id"]: c for c in field["x-available_profiles"]}
    assert "reporting_audit" not in field["enum"]
    assert cards.keys() == set(field["enum"])
    assert cards["document_summary"]["deliverable"] != cards["document_comparison"]["deliverable"]
    for name in ("document_summary", "document_comparison", "capture_graph_review"):
        assert worker_profiles.select_profile(name).tools_for(("read_file",)) == ()
    assert "do not select tools per intent" in field["description"]
    assert "Use max_tool_calls=0 for tool-free document profiles." in field["description"]
    assert "list only tools the profile allows" not in field["description"]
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
    assert {"browser_login", "auth_context_handoff"} <= set(
        profile.allowed_tools or ()
    )
    assert "prepare_e2e_body" not in (profile.allowed_tools or ())
    assert profile.selection is not None


def test_xss_proof_receives_run_local_handoff_with_login_tools():
    from base_harness.app import _task_tooling
    from base_harness.config import PolicyConfig, ToolLimits
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import DefaultToolExecutor
    from base_harness.tools.auth import AuthContextStore
    from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
    from base_harness.tools.transactions import TransactionStore
    from base_harness.types import ToolContext, ToolOutput, ToolSpec

    traffic = TransactionStore()
    public = ToolRegistry()
    public.register_all(
        ToolSpec(name, name, {"type": "object"}, lambda *_: None)
        for name in ("http_request", "prepare_e2e_body", "unrelated")
    )
    calls = []
    public.register(ToolSpec(
        "browser_login", "Login with credential_id", {
            "type": "object",
            "properties": {
                "credential_id": {"type": "string", "enum": ["operator_ref"]},
                "password": {"type": "string"},
                "user_id": {"type": "string"},
            },
            "required": ["password", "user_id"],
            "additionalProperties": False,
        },
        lambda args, _context: calls.append(dict(args)) or ToolOutput("accepted"),
    ))
    public.register(auth_context_handoff_tool(AuthContextStore(), traffic))
    executor = DefaultToolExecutor(
        public, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("example.test",))), ToolLimits()
    )
    snapshot = worker_profiles.load_snapshot()
    profile = snapshot.profiles["xss_proof"]
    worker_catalog, worker_executor = _task_tooling(
        snapshot, profile, ("http_request", "prepare_e2e_body", "browser_login"),
        5, public, executor,
    )
    login = worker_catalog.get("browser_login")
    assert login is not None
    schema = login.function_schema()["function"]["parameters"]
    assert "credential_id" in schema["required"]
    assert "password" not in schema["properties"]
    assert "user_id" not in schema["properties"]
    assert "password" not in schema["required"]
    assert "user_id" not in schema["required"]
    assert login.handler(
        {"credential_id": "operator_ref", "password": ""}, ToolContext("run", "bad")
    ).is_error
    assert login.handler(
        {"credential_id": "operator_ref", "user_id": ""}, ToolContext("run", "bad2")
    ).is_error
    assert login.handler({"credential_id": []}, ToolContext("run", "bad3")).is_error
    assert not calls
    from base_harness.types import ToolCall, ToolStatus
    invalid = worker_executor.execute(
        ToolCall("invalid", "browser_login", {"credential_id": "operator_ref", "password": ""}),
        ToolContext("run", "invalid"),
    )
    assert invalid.status is ToolStatus.INVALID_ARGS
    assert not calls
    assert login.handler(
        {"credential_id": "operator_ref"}, ToolContext("run", "ok")
    ) == ToolOutput("accepted")
    assert calls == [{"credential_id": "operator_ref"}]
    # BUG-15: the task's list omitted auth_context_handoff, so it is not regranted.
    assert worker_catalog.get("auth_context_handoff") is None
    assert worker_catalog.get("prepare_e2e_body") is None
    assert worker_catalog.get("unrelated") is None
    listed_catalog, _ = _task_tooling(
        snapshot, profile, ("http_request", "browser_login", "auth_context_handoff"),
        5, public, executor,
    )
    assert listed_catalog.get("auth_context_handoff") is public.get("auth_context_handoff")
    bola_catalog, _ = _task_tooling(
        snapshot, snapshot.profiles["bola_idor"], ("browser_login",), 5, public, executor,
    )
    assert bola_catalog.get("browser_login") is public.get("browser_login")
    assert "password" in bola_catalog.get("browser_login").parameters["properties"]


def test_xss_proof_hides_login_without_credential_reference():
    from base_harness.app import _task_tooling
    from base_harness.config import PolicyConfig, ToolLimits
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import DefaultToolExecutor
    from base_harness.types import ToolSpec

    public = ToolRegistry()
    public.register(ToolSpec("browser_login", "login", {
        "type": "object", "properties": {"password": {"type": "string"}},
        "required": ["password"], "additionalProperties": False,
    }, lambda *_: "unexpected"))
    executor = DefaultToolExecutor(
        public, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("example.test",))), ToolLimits()
    )
    snapshot = worker_profiles.load_snapshot()
    catalog, _ = _task_tooling(
        snapshot, snapshot.profiles["xss_proof"], ("browser_login",), 5, public, executor,
    )
    assert catalog.get("browser_login") is None
    assert all(item["function"]["name"] != "browser_login" for item in catalog.schemas())


def test_file_download_profile_loads_skill_and_limits_tools():
    profile = worker_profiles.select_profile("file_download_proof")
    assert profile.tools_for(
        (
            "browser_login",
            "http_request",
            "file_download_find_candidates",
            "file_download_plan",
            "file_download_verify",
            "auth_context_handoff",
        )
    ) == (
        "http_request",
        "file_download_find_candidates",
        "file_download_plan",
        "file_download_verify",
        "auth_context_handoff",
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
    """One-shot plans still carry per-task tools, so their profile limit rejects, not drops.

    The iterative planner never selects tools: a `tools` key is a schema error there.
    """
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
    task = {k: v for k, v in item.items() if k != "intent"}
    with pytest.raises(PlannerError, match="task dl: tools not allowed by profile") as caught:
        planner.parse("download", json.dumps({"tasks": [task]}))
    message = str(caught.value)
    assert "tools not allowed by profile file_download_proof: browser_login." in message
    assert "allows only: http_request, http_extract" in message
    assert "use profile general" in message
    # Within the profile, or under general (allowed_tools=null), nothing is rejected.
    ok = {**task, "tools": ["http_request", "file_download_verify"]}
    assert planner.parse("download", json.dumps({"tasks": [ok]})).tasks[0].tools == (
        "http_request", "file_download_verify",
    )
    # The iterative decision schema has no tools property at all.
    decision = {"action": "continue", "summary": "verify", "intents": [item]}
    with pytest.raises(PlannerError, match="'tools' was unexpected"):
        planner.parse_decision(ObjectiveSpec("download"), json.dumps(decision))
    clean = {k: v for k, v in item.items() if k != "tools"}
    parsed = planner.parse_decision(
        ObjectiveSpec("download"), json.dumps({**decision, "intents": [clean]})
    )
    assert parsed.intents[0].tools == ()
    assert parsed.intents[0].profile_id == "file_download_proof"


def test_tool_free_profile_rejects_tool_budget_in_iterative_decisions():
    from base_harness.planner import PlannerError
    from base_harness.types import ObjectiveSpec

    planner = Planner(ScriptedClient([]), ToolRegistry())
    item = {
        "id": "doc", "profile_id": "document_summary", "intent": "summarize",
        "task": "summarize", "instructions": "summarize the document",
        "max_steps": 3, "max_tool_calls": 2,
    }
    decision = {"action": "continue", "summary": "doc", "intents": [item]}
    with pytest.raises(PlannerError, match="profile document_summary is tool-free"):
        planner.parse_decision(ObjectiveSpec("doc"), json.dumps(decision))
    ok = {**item, "max_tool_calls": 0}
    parsed = planner.parse_decision(
        ObjectiveSpec("doc"), json.dumps({**decision, "intents": [ok]})
    )
    assert parsed.intents[0].max_tool_calls == 0


def test_resolve_tools_derives_the_profile_intersected_with_the_registry(
    roots: tuple[Path, Path],
) -> None:
    profiles, _ = roots
    write_profile(profiles, "narrow", allowed_tools=["a", "b", "c"])
    write_profile(profiles, "open")
    write_profile(profiles, "none", allowed_tools=[])
    loaded = worker_profiles.load_profiles()
    narrow, open_, none = loaded["narrow"], loaded["open"], loaded["none"]
    available = ("c", "a", "z")
    # Empty request: the whole profile, in profile order, limited to what is registered.
    assert narrow.resolve_tools((), available) == ("a", "c")
    assert narrow.resolve_tools((), iter(available)) == ("a", "c")
    # Non-empty request (harness narrowing): within the profile and the registry.
    assert narrow.resolve_tools(("c", "z", "b"), available) == ("c",)
    # An unrestricted profile gets everything registered; a request still narrows it.
    assert open_.resolve_tools((), available) == available
    assert open_.resolve_tools(("a", "x"), available) == ("a",)
    # A tool-free profile gets nothing.
    assert none.resolve_tools((), available) == ()
    assert none.resolve_tools(("a",), available) == ()
    # effective_tools is the shared entry point and an unknown profile has no tools.
    assert worker_profiles.effective_tools(narrow, (), available) == ("a", "c")
    assert worker_profiles.effective_tools(narrow, ("a",), available) == ("a",)
    assert worker_profiles.effective_tools(None, ("a",), available) == ()
    assert worker_profiles.tool_free(none)
    assert not worker_profiles.tool_free(narrow)
    assert not worker_profiles.tool_free(open_)


def test_tool_free_covers_documents_but_not_private_only_profiles():
    snapshot = worker_profiles.load_snapshot()
    assert worker_profiles.tool_free(snapshot.profiles["document_summary"])
    assert worker_profiles.tool_free(snapshot.profiles["capture_graph_review"])
    # document_comparison has only a private text tool: not tool-free, no public tools.
    comparison = snapshot.profiles["document_comparison"]
    assert comparison.allowed_tools == () and comparison.private_tools
    assert not worker_profiles.tool_free(comparison)
    assert not worker_profiles.tool_free(snapshot.profiles["general"])


def _worker_names(registry, profile_id, budget=5):
    from base_harness.app import _task_tooling

    snapshot = worker_profiles.load_snapshot()
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("t.test",))), ToolLimits()
    )
    catalog, _ = _task_tooling(
        snapshot, snapshot.profiles[profile_id], (), budget, registry, executor,
        derive_from_profile=True,
    )
    return snapshot, catalog.names()


# T8
@pytest.mark.parametrize("with_login", [True, False])
def test_worker_resolves_tools_from_profile_intersected_with_catalog(with_login):
    registry = _wide_registry() if with_login else _default_registry()
    assert ("browser_login" in registry.names()) is with_login
    snapshot, sqli = _worker_names(registry, "sqli_proof")
    expected = [
        name for name in snapshot.profiles["sqli_proof"].allowed_tools if name in registry.names()
    ]
    assert sorted(sqli) == sorted(expected)
    assert len(sqli) == (12 if with_login else 11)  # report_review joined in Iter32
    assert "report_review" in sqli and "report_finding" not in sqli

    snapshot, general = _worker_names(registry, "general")
    general_json = json.loads(
        (Path(worker_profiles.__file__).resolve().parents[2] / "profiles" / "workers"
         / "general.json").read_text(encoding="utf-8")
    )["allowed_tools"]
    # verifier_baseline (prompts/CHANGELOG.md 2026-12-12 Iter42), passive_http_verify
    # (Coverage Unlock ENH-10; served only when the run enables it), and Iter52 Track B's
    # one-call host verifiers file_download_verify_flow (with file_download_find_candidates,
    # which its attestation requires) and auth_token_tamper_verify. Iter66: web_search, which
    # the engine registers per run (app_research), so this default registry leaves it out.
    # Iter80: code_sandbox joined general.json alongside web_search.
    assert len(general_json) == 37
    assert "web_search" in general_json and "web_search" not in registry.names()
    assert sorted(general) == sorted(name for name in general_json if name in registry.names())
    assert ("browser_login" in general) is with_login
    assert not [n for n in general if n.startswith(("sqli_", "blind_sqli_", "bola_"))]
    assert not [n for n in general if n.startswith("xss_verify_")]
    assert "xss_surface_map" in general and "file_download_discover_urls" in general

    # A zero tool budget never gets tools, whatever the profile allows.
    for profile_id in ("general", "sqli_proof"):
        assert _worker_names(registry, profile_id, budget=0)[1] == []


# T18
def _cards(schema):
    field = schema["properties"]["intents"]["items"]["properties"]["profile_id"]
    return {card["id"]: card for card in field["x-available_profiles"]}


def test_profile_cards_carry_run_resolved_tool_names():
    limits = LoopLimits()
    plain = _cards(decision_schema(_default_registry(), limits, 1))
    wide = _cards(decision_schema(_wide_registry(), limits, 1))
    assert "xss_browser_probe" not in plain["xss_proof"]["tools"]
    assert "xss_browser_probe" in wide["xss_proof"]["tools"]
    assert "xss_browser_probe" not in plain["general"]["tools"]
    assert "browser_login" in wide["general"]["tools"]
    assert "browser_login" not in plain["general"]["tools"]
    # Names only, in the profile's own order, limited to this registry; private tools last.
    snapshot = worker_profiles.load_snapshot()
    registered = set(_wide_registry().names())
    for profile_id, card in wide.items():
        profile = snapshot.profiles[profile_id]
        public = [name for name in profile.allowed_tools or () if name in registered]
        assert card["tools"] == [*public, *profile.private_tools], profile_id
    assert wide["document_comparison"]["tools"] == ["text_compare_documents"]
    assert wide["document_summary"]["tools"] == []
    # Cards do not depend on the round or the intent budget.
    assert _cards(decision_schema(_wide_registry(), limits, 4)) == wide


def test_profile_cards_in_the_system_prompt_are_identical_across_rounds():
    from base_harness.types import ExplorationState, ObjectiveSpec

    registry = _wide_registry()
    spec = ObjectiveSpec("check")

    def cards_in_system(round_index: int):
        state = ExplorationState(run_id="r1", round_index=round_index - 1)
        budgets = compute_budgets(spec, state, None, None, None)
        system = build_decision_messages(
            spec, state, registry, LoopLimits(), round_index, budgets
        )[0].content
        schema, _ = json.JSONDecoder().raw_decode(system.split("Schema: ", 1)[1])
        return _cards(schema)

    first = cards_in_system(1)
    assert cards_in_system(3) == first
    assert "xss_browser_probe" in first["xss_proof"]["tools"]


def test_one_shot_schema_profile_field_has_no_tools_in_cards():
    registry = _wide_registry()
    task = Planner(ScriptedClient([]), registry)._schema()["properties"]["tasks"]["items"]
    cards = task["properties"]["profile_id"]["x-available_profiles"]
    assert cards and all("tools" not in card for card in cards)
    # The one-shot task still selects tools itself.
    assert "tools" in task["properties"]


# ---------------------------------------------------------------- task-nature groups


def write_group(root: Path, name: str, **changes: object) -> Path:
    groups = root / "profiles" / "groups"
    groups.mkdir(parents=True, exist_ok=True)
    data = {
        "schema_version": 1, "id": name, "title": name.title(), "description": "d",
        "display_order": 1, "suggested_tier": "balanced",
    }
    data.update(changes)
    path = groups / f"{name}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


_BASELINE_GROUPS = ("recon_auth", "machine_oracle", "browser_verify", "authz_logic",
                    "evidence_review")
_BASELINE_LEAF_GROUPS = {
    "general": "recon_auth",
    "pentest_oracle": "machine_oracle",
    "sqli_proof": "machine_oracle",
    "file_download_proof": "machine_oracle",
    "xss_proof": "browser_verify",
    "bola_idor": "authz_logic",
    "sqli_exposure": "evidence_review",
    "capture_graph_review": "evidence_review",
    "document_summary": "evidence_review",
    "document_comparison": "evidence_review",
}


def test_shipped_groups_cover_every_shipped_leaf() -> None:
    # Subset checks: adding a profiles/groups/*.json or a leaf file must not break this test.
    snapshot = worker_profiles.load_snapshot()
    ordered = snapshot.groups_in_order()
    assert set(_BASELINE_GROUPS) <= set(snapshot.groups)
    assert [(g.display_order, g.id) for g in ordered] == sorted(
        (g.display_order, g.id) for g in snapshot.groups.values()
    )
    # The baseline groups keep their relative display order.
    baseline_order = [g.id for g in ordered if g.id in _BASELINE_GROUPS]
    assert baseline_order == list(_BASELINE_GROUPS)
    shipped = {pid: p.group for pid, p in snapshot.profiles.items()}
    assert _BASELINE_LEAF_GROUPS.items() <= shipped.items()
    assert set(snapshot.group_members("machine_oracle")) >= {
        "file_download_proof", "pentest_oracle", "sqli_proof",
    }


def test_root_without_groups_dir_loads_no_groups(roots: tuple[Path, Path]) -> None:
    profiles, _ = roots
    write_profile(profiles, "plain")
    snapshot = worker_profiles.load_snapshot()
    assert dict(snapshot.groups) == {}
    assert snapshot.profiles["plain"].group is None


def test_new_group_and_leaf_files_load_without_code_changes(
    roots: tuple[Path, Path], tmp_path: Path
) -> None:
    profiles, _ = roots
    write_group(tmp_path, "cloud_misconfig", display_order=9, suggested_tier=None)
    write_group(tmp_path, "first_group", display_order=0)
    write_profile(profiles, "bucket_policy", group="cloud_misconfig", allowed_tools=["read"])
    write_profile(profiles, "loose")
    before = worker_profiles.load_snapshot()
    assert [g.id for g in before.groups_in_order()] == ["first_group", "cloud_misconfig"]
    group = before.groups["cloud_misconfig"]
    assert (group.title, group.display_order, group.suggested_tier) == (
        "Cloud_Misconfig", 9, None,
    )
    assert before.profiles["bucket_policy"].group == "cloud_misconfig"
    assert before.profiles["loose"].group is None
    assert before.group_members("cloud_misconfig") == ("bucket_policy",)
    # Group files are capability files: editing one changes the snapshot digest.
    write_group(tmp_path, "first_group", display_order=3)
    assert worker_profiles.load_snapshot().digest != before.digest


def test_leaf_naming_a_missing_group_fails(roots: tuple[Path, Path], tmp_path: Path) -> None:
    profiles, _ = roots
    write_group(tmp_path, "known")
    write_profile(profiles, "ok", group="known")
    worker_profiles.load_snapshot()
    write_profile(profiles, "orphan", group="missing")
    with pytest.raises(ValueError, match="orphan.json: unknown group 'missing'"):
        worker_profiles.load_snapshot()
    write_profile(profiles, "orphan", group=7)
    with pytest.raises(ValueError, match="unknown group 7"):
        worker_profiles.load_snapshot()


def test_group_id_colliding_with_leaf_id_fails(roots: tuple[Path, Path], tmp_path: Path) -> None:
    profiles, _ = roots
    write_profile(profiles, "shared")
    write_group(tmp_path, "other")
    worker_profiles.load_snapshot()
    write_group(tmp_path, "shared")
    with pytest.raises(ValueError, match="'shared' collides with group"):
        worker_profiles.load_snapshot()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"schema_version": 2}, "schema_version must be 1"),
        ({"title": ""}, "title must be a short nonempty text"),
        ({"description": 5}, "description must be"),
        ({"display_order": "1"}, "display_order must be an integer"),
        ({"display_order": True}, "display_order must be an integer"),
        ({"suggested_tier": "Not A Tier"}, "suggested_tier"),
        ({"members": ["x"]}, "unknown \\['members'\\]"),
        ({"id": "other_name"}, "must match the file name"),
        ({"id": "bad id"}, "invalid group id"),
    ],
)
def test_invalid_group_file_fails(
    roots: tuple[Path, Path], tmp_path: Path, change: dict, message: str
) -> None:
    write_group(tmp_path, "grp", **change)
    with pytest.raises(ValueError, match=message):
        worker_profiles.load_snapshot()


def test_group_file_missing_required_key_fails(roots: tuple[Path, Path], tmp_path: Path) -> None:
    path = write_group(tmp_path, "grp")
    data = json.loads(path.read_text())
    del data["display_order"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="missing \\['display_order'\\]"):
        worker_profiles.load_snapshot()


def test_group_provider_defaults_expand_and_leaf_keys_win(
    roots: tuple[Path, Path], tmp_path: Path
) -> None:
    # Isolated catalog: exact member sets cannot drift when the repository adds leaves.
    profiles, _ = roots
    write_group(tmp_path, "oracle_grp")
    write_group(tmp_path, "other_grp")
    for leaf in ("leaf_a", "leaf_b", "leaf_c"):
        write_profile(profiles, leaf, group="oracle_grp")
    write_profile(profiles, "outsider", group="other_grp")
    write_profile(profiles, "general")
    snapshot = worker_profiles.load_snapshot()
    declared = {"group:oracle_grp": "oracle.json", "leaf_b": "leaf_b.json"}
    assert worker_profiles.expand_group_provider_files(declared, snapshot, None) == {
        "leaf_a": "oracle.json",
        "leaf_b": "leaf_b.json",
        "leaf_c": "oracle.json",
    }
    # Only selected leaves receive the group default.
    selected = ("general", "leaf_a", "leaf_b", "outsider")
    assert worker_profiles.expand_group_provider_files(declared, snapshot, selected) == {
        "leaf_a": "oracle.json", "leaf_b": "leaf_b.json",
    }
    with pytest.raises(ValueError, match="unknown worker group 'nope'"):
        worker_profiles.expand_group_provider_files({"group:nope": "x"}, snapshot, None)


# ---------------------------------------------------------------- worker_profiles group selectors


def _selector_catalog(tmp_path: Path, profiles: Path) -> worker_profiles.CapabilitySnapshot:
    """Isolated catalog shaped like the shipped groups, plus one group with no members."""
    write_group(tmp_path, "recon_auth", display_order=1)
    write_group(tmp_path, "machine_oracle", display_order=2)
    write_group(tmp_path, "browser_verify", display_order=3)
    write_group(tmp_path, "authz_logic", display_order=4)
    write_group(tmp_path, "empty_grp", display_order=9)
    for leaf, group in (
        ("general", "recon_auth"), ("pentest_oracle", "machine_oracle"),
        ("sqli_proof", "machine_oracle"), ("file_download_proof", "machine_oracle"),
        ("xss_proof", "browser_verify"), ("bola_idor", "authz_logic"),
    ):
        write_profile(profiles, leaf, group=group)
    return worker_profiles.load_snapshot()


@pytest.mark.parametrize(
    ("group", "selected"),
    [("machine_oracle", ("general", "bola_idor")), ("empty_grp", None)],
    ids=["unselected-group", "empty-group-without-selection"],
)
def test_group_provider_route_requires_an_active_member(
    roots: tuple[Path, Path], tmp_path: Path, group: str, selected: tuple[str, ...] | None
) -> None:
    profiles, _ = roots
    snapshot = _selector_catalog(tmp_path, profiles)
    with pytest.raises(ValueError, match=rf"group:{group}: has no active members"):
        worker_profiles.expand_group_provider_files(
            {f"group:{group}": "provider.json"}, snapshot, selected
        )


def test_group_selectors_expand_to_leaves_in_catalog_order(
    roots: tuple[Path, Path], tmp_path: Path
) -> None:
    snapshot = _selector_catalog(tmp_path, roots[0])
    expand = worker_profiles.expand_worker_profile_selectors
    # Each group contributes its members in catalog order (sorted ids), groups in declared order.
    assert expand(
        ["group:recon_auth", "group:machine_oracle", "group:authz_logic"], snapshot
    ) == ("general", "file_download_proof", "pentest_oracle", "sqli_proof", "bola_idor")
    # Leaves pass through; a leaf already brought in by a group keeps its first position.
    assert expand(["group:machine_oracle", "sqli_proof", "general"], snapshot) == (
        "file_download_proof", "pentest_oracle", "sqli_proof", "general",
    )
    assert expand(["bola_idor", "general"], snapshot) == ("bola_idor", "general")
    # An empty group adds nothing; alone it selects nothing, which is refused.
    assert expand(["group:empty_grp", "general"], snapshot) == ("general",)
    with pytest.raises(ValueError, match="selects no worker profile"):
        expand(["group:empty_grp"], snapshot)


@pytest.mark.parametrize(
    ("selectors", "message"),
    [
        (["group:nonexistent"], r"unknown worker group 'nonexistent'; known: authz_logic"),
        (["general", "no_such_leaf"], r"unknown worker profile id 'no_such_leaf'"),
    ],
)
def test_group_selector_expansion_rejects_unknown_ids(
    roots: tuple[Path, Path], tmp_path: Path, selectors: list[str], message: str
) -> None:
    snapshot = _selector_catalog(tmp_path, roots[0])
    with pytest.raises(ValueError, match=message):
        worker_profiles.expand_worker_profile_selectors(selectors, snapshot)



def test_file_download_worker_acquires_a_handed_off_session_without_logging_in():
    """BUG-15: an authenticated download route needs the account context another worker
    published. The profile-derived catalog serves auth_context_handoff and never
    browser_login; a task or stage list that omits handoff keeps it excluded."""
    from base_harness.app import _task_tooling
    from base_harness.config import PolicyConfig, ToolLimits
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import DefaultToolExecutor
    from base_harness.types import ToolSpec

    public = ToolRegistry()
    for name in ("browser_login", "http_request", "auth_context_handoff", "file_download_verify"):
        public.register(ToolSpec(name, name, {
            "type": "object", "properties": {}, "additionalProperties": False,
        }, lambda *_: "unused"))
    executor = DefaultToolExecutor(
        public, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("example.test",))), ToolLimits()
    )
    snapshot = worker_profiles.load_snapshot()
    profile = snapshot.profiles["file_download_proof"]
    assert "auth_context_handoff" in profile.allowed_tools
    derived, _ = _task_tooling(
        snapshot, profile, (), 5, public, executor, derive_from_profile=True,
    )
    assert derived.get("auth_context_handoff") is not None
    assert derived.get("browser_login") is None
    listed, _ = _task_tooling(
        snapshot, profile, ("http_request", "auth_context_handoff"), 5, public, executor,
    )
    assert listed.get("auth_context_handoff") is not None
    for names in (("http_request", "file_download_verify"), ("browser_login", "http_request")):
        for derive in (False, True):
            catalog, _ = _task_tooling(
                snapshot, profile, names, 5, public, executor, derive_from_profile=derive,
            )
            # The exclusion is respected: nothing regrants handoff (BUG-15 review).
            assert catalog.get("auth_context_handoff") is None, (names, derive)
            assert catalog.get("browser_login") is None, (names, derive)
    # The skill tells the worker to acquire (or revalidate), not to log in.
    (instructions,) = _profile_instructions(profile)
    assert 'auth_context_handoff`의 `action="acquire"`' in instructions
