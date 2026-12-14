"""Single-source-of-truth checks across profiles, tools, prompts and skills (Track C5)."""

from __future__ import annotations

import ast
import dataclasses
import re
from pathlib import Path
from types import MappingProxyType

import pytest

from base_harness import worker_profiles
from base_harness.app_research import RESEARCH_TOOL_NAMES
from base_harness.config import CredentialReference, LoopLimits, PolicyConfig, ToolLimits
from base_harness.planner.iterative import (
    NO_PERMISSION_TOOLS_TEXT,
    build_decision_messages,
    compute_budgets,
    decision_schema,
    permission_tools_text,
)
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.prompts import load_prompt
from base_harness.scan_selection import scoped_snapshot
from base_harness.tools import ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.auth.token_tamper import AuthTokenTamperSettings
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    INTERACTIVE_HTTP_GUARD_TOOLS,
    MUTATING_PERMISSION_TOOLS,
    PERMISSION_REQUEST_TOOLS,
    REVIEW_TOOL_NAMES,
    ExplorationState,
    ObjectiveSpec,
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
_UNUSED_ARTIFACT_ROOT = Path("/nonexistent/capability-consistency")
_TOOL_TOKEN = re.compile(r"\b(?:xss|http|bola)_[a-z0-9_]*[a-z0-9]\b")


def _builtin_specs() -> list[ToolSpec]:
    """Default tools with every optional suite that needs no live service switched on."""
    policy = PolicyConfig(allowed_hosts=("site.test",))
    guard = DefaultPolicyGuard(policy)
    return default_tools(
        TransactionStore(), ToolLimits(), auth_store=AuthContextStore(),
        browser_login_policy=policy, browser_e2e_guard=guard,
        login_credentials={"test": CredentialReference("test", "user", "password")},
        xss_live_browser=True, xss_browser_policy=policy,
        xss_browser_observer=lambda *args, **kwargs: None,
        param_discover_authorize_for=lambda spec: (
            lambda method, url, worker_run_id: guard.check(
                spec, {"method": method, "url": url}, worker_run_id=worker_run_id,
            )
        ),
        # Coverage Unlock host verifiers (general, auth_tamper). Building the specs writes
        # nothing; no call runs here, so the artifact roots are never created.
        passive_http_verify_artifact_root=_UNUSED_ARTIFACT_ROOT / "passive",
        auth_token_tamper=AuthTokenTamperSettings(("test",)),
        auth_token_tamper_artifact_root=_UNUSED_ARTIFACT_ROOT / "tamper",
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
    # The engine adds the research tools to every default-tool run registry (app_research).
    return frozenset(
        {spec.name for spec in _builtin_specs()} | _declared_tool_names() | RESEARCH_TOOL_NAMES
    )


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
        "browser_login", "browser_e2e_flow", "browser_e2e_discover",
        "browser_e2e_probe",
        "xss_browser_cookie_login",
        "xss_send_png_attachment",
    }
    assert set(PERMISSION_REQUEST_TOOLS) == expected
    assert registered >= PERMISSION_REQUEST_TOOLS
    guard_tools, mutating_tools = INTERACTIVE_HTTP_GUARD_TOOLS, MUTATING_PERMISSION_TOOLS
    assert guard_tools == PERMISSION_REQUEST_TOOLS - {
        "browser_login", "xss_browser_cookie_login",
    }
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
        domain_procedures="", schema="{}",
    )
    assert f"Permission requests are only for {permission_tools_text()}." in rendered


def _permission_catalog() -> ToolRegistry:
    """Every permission tool plus read_file as inert stubs (the BOLA sender is app-assembled)."""
    catalog = ToolRegistry()
    catalog.register_all(
        ToolSpec(name, name, {"type": "object"}, lambda args, ctx: None)
        for name in sorted(PERMISSION_REQUEST_TOOLS | {"read_file"})
    )
    return catalog


def _permission_enum(catalog, snap):
    schema = decision_schema(catalog, LoopLimits(), 1, snap)
    return schema["properties"]["permission_requests"]["items"]["properties"]["tool"]


def _system_prompt(catalog, snap) -> str:
    spec, state = ObjectiveSpec("check"), ExplorationState(run_id="r1")
    budgets = compute_budgets(spec, state, None, None, None)
    return build_decision_messages(spec, state, catalog, LoopLimits(), 1, budgets, snap)[0].content


def _document_only(snap):
    keep = {"document_summary", "capture_graph_review"}
    return dataclasses.replace(
        snap,
        profiles=MappingProxyType({k: v for k, v in snap.profiles.items() if k in keep}),
    )


# T5
def test_permission_tools_are_strictly_profile_scoped(snapshot):
    catalog = _permission_catalog()
    sqli = worker_profiles.restrict_snapshot(snapshot, ("general", "sqli_proof"))
    enum = _permission_enum(catalog, sqli)["enum"]
    assert enum == [
        "browser_e2e_discover", "browser_e2e_flow", "browser_e2e_probe",
        "browser_login", "http_request",
        "http_send",
    ]
    assert (
        "Permission requests are only for browser_e2e_discover, browser_e2e_flow, "
        "browser_e2e_probe, browser_login, http_request, and http_send."
        in _system_prompt(catalog, sqli)
    )

    xss = worker_profiles.restrict_snapshot(snapshot, ("general", "xss_proof"))
    xss_enum = _permission_enum(catalog, xss)["enum"]
    assert {"xss_send_marker_post", "xss_send_planned_post", "xss_browser_probe_post"} <= set(
        xss_enum
    )
    assert not any(name.startswith("bola_") for name in xss_enum)
    xss_system = _system_prompt(catalog, xss)
    assert f"Permission requests are only for {permission_tools_text(xss_enum)}." in xss_system
    assert "bola_send_normal_post_preview" not in xss_system.split("Schema: ")[0]

    bola = worker_profiles.restrict_snapshot(snapshot, ("general", "bola_idor"))
    bola_enum = _permission_enum(catalog, bola)["enum"]
    assert "bola_send_normal_post_preview" in bola_enum
    assert not any(name.startswith("xss_") for name in bola_enum)


def test_permission_tools_text_forms():
    assert permission_tools_text(["http_request"]) == "http_request"
    assert permission_tools_text({"http_send", "http_request"}) == "http_request and http_send"
    assert (
        permission_tools_text(["http_send", "browser_login", "http_request"])
        == "browser_login, http_request, and http_send"
    )
    assert permission_tools_text(()) == ""
    assert permission_tools_text() == permission_tools_text(PERMISSION_REQUEST_TOOLS)


def test_permission_prose_for_scan_only_runs(snapshot):
    catalog = _permission_catalog()
    # Two names: sqli_proof (plus its sqli_exposure companion) reaches only http_request/send.
    sqli_scan = scoped_snapshot(snapshot, ("sqli_proof",))
    assert set(sqli_scan.profiles) == {"sqli_proof", "sqli_exposure"}
    assert _permission_enum(catalog, sqli_scan)["enum"] == ["http_request", "http_send"]
    system = _system_prompt(catalog, sqli_scan)
    assert "- Permission requests are only for http_request and http_send." in system
    # One name: the file download profile only has http_request.
    download_scan = scoped_snapshot(snapshot, ("file_download_proof",))
    assert _permission_enum(catalog, download_scan)["enum"] == ["http_request"]
    system = _system_prompt(catalog, download_scan)
    assert "- Permission requests are only for http_request." in system
    # Zero names: no profile reaches a permission tool, so the whole bullet is replaced.
    documents = _document_only(snapshot)
    assert _permission_enum(catalog, documents) is False
    system = _system_prompt(catalog, documents)
    assert f"- {NO_PERMISSION_TOOLS_TEXT}" in system
    assert "Permission requests are only for" not in system


# T15 exemptions: tools registered or declared in src that no profile lists, with the reason.
# Each claim is re-verified below against the source tree.
_RUN_ARCHIVE = frozenset(REVIEW_TOOL_NAMES)  # capture_explorer, run_db_read, capture_graph
_PRIVATE_SQLMAP = "sqlmap_sqli_scan"  # operator-configured private scan _task_tooling attaches
# Tool factories no production registry calls (declared in src, never registered by a run).
_UNREGISTERED_FACTORIES = {
    "xss_stored_get_write": "xss_stored_get_write_tool",  # only an approval-ledger tool name
    "xss_goal_navigation": "xss_goal_navigation_tool",
    "xss_canary_transfer": "xss_canary_transfer_tool",
    "xss_browser_fixture": "xss_browser_fixture_tool",  # offline synthetic test fixture
}
_BENCHMARK_ONLY = frozenset({"benchmark_plan", "benchmark_verify"})  # owasp_tools(), tests only
_REACHABILITY_EXEMPT = (
    _RUN_ARCHIVE | {_PRIVATE_SQLMAP} | set(_UNREGISTERED_FACTORIES) | _BENCHMARK_ONLY
)


def _src_text() -> str:
    return "\n".join(
        path.read_text(encoding="utf-8") for path in sorted(SRC.rglob("*.py"))
    )


# T15
def test_every_registered_or_declared_tool_is_reachable_or_explicitly_exempt(
    snapshot, registered
):
    reachable = {
        name for profile in snapshot.profiles.values() for name in profile.allowed_tools or ()
    }
    # The general profile is an explicit allowlist now, so a new tool is no longer implicitly
    # reachable through it: nothing may fall outside both sets.
    assert snapshot.profiles["general"].allowed_tools is not None
    unreachable = registered - reachable
    assert unreachable == _REACHABILITY_EXEMPT, {
        "newly_unreachable": sorted(unreachable - _REACHABILITY_EXEMPT),
        "stale_exemptions": sorted(_REACHABILITY_EXEMPT - unreachable),
    }


def test_reachability_exemptions_match_the_source_tree(snapshot):
    src = _src_text()
    for factory in _UNREGISTERED_FACTORIES.values():
        # Defined once, never called: no registry builds it.
        assert src.count(f"{factory}(") == 1, factory
        assert f"def {factory}(" in src, factory
    assert "owasp_tools(" in src and src.count("owasp_tools(") == 1  # definition only
    assert "benchmark_plan" in src
    # Run-archive tools are registered only when the registry opts in.
    assert "allow_run_archive" in (SRC / "tools" / "registry.py").read_text(encoding="utf-8")
    # The private scan is attached by run configuration, not through any profile file.
    run_plan = (SRC / "run_plan.py").read_text(encoding="utf-8")
    assert f"private_tools.{_PRIVATE_SQLMAP}" in run_plan
    assert not any(
        _PRIVATE_SQLMAP in (profile.allowed_tools or ()) for profile in snapshot.profiles.values()
    )


_NON_GET_SENDER = re.compile(r"(^|_)(send|post)(_|$)")
# Tools that can send a non-GET request under a gate other than the spec's mutating flag.
_OWN_GATE_SENDERS = {
    # Private verifier: operator-bound one-use grants, exact case_id, final owner state check.
    "bola_observed_post_case": "BolaPostGate + operator-bound observed POST grants",
    # GET-only browser preview (the ToolSpec has no method argument); not a non-GET sender.
    "bola_send_normal_preview": "GET-only preview",
    "param_discover_post": "self-authorizing through each http_send POST approval",
}


def _declared_mutating() -> dict[str, bool]:
    """Literal-name ToolSpec constructions in src -> whether mutating=True is spelled out."""
    result: dict[str, bool] = {}
    for path in (*sorted((SRC / "tools").rglob("*.py")), SRC / "app.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = getattr(node.func, "id", getattr(node.func, "attr", None))
            if func not in {"ToolSpec", "replace"}:
                continue
            keywords = {k.arg: k.value for k in node.keywords}
            name = keywords.get("name")
            if name is None and func == "ToolSpec" and node.args:
                name = node.args[0]
            if isinstance(name, ast.Constant) and isinstance(name.value, str):
                flag = keywords.get("mutating")
                result[name.value] = result.get(name.value, False) or (
                    isinstance(flag, ast.Constant) and flag.value is True
                )
    return result


# T16
def test_tools_that_can_send_non_get_requests_are_gated(snapshot):
    specs = {spec.name: spec for spec in _builtin_specs()}
    declared = _declared_mutating()
    in_profiles = {
        name for profile in snapshot.profiles.values() for name in profile.allowed_tools or ()
    }

    def sends_non_get(name: str) -> bool:
        spec = specs.get(name)
        method = ((spec.parameters or {}).get("properties", {}).get("method") if spec else None)
        if isinstance(method, dict):
            values = set(method.get("enum", ())) | (
                {method["const"]} if "const" in method else set()
            )
            if values - {"GET", "HEAD", "OPTIONS"}:
                return True
        return bool(_NON_GET_SENDER.search(name))

    senders = {name for name in in_profiles if sends_non_get(name)}
    # The rule is not vacuous: the known senders are all found.
    assert {"http_send", "xss_send_marker_post", "bola_send_normal_post_preview"} <= senders
    for name in sorted(senders):
        mutating = (specs[name].mutating if name in specs else False) or declared.get(name, False)
        assert (
            mutating or name in PERMISSION_REQUEST_TOOLS or name in _OWN_GATE_SENDERS
        ), f"{name} can send but is neither mutating, a permission tool, nor own-gated"
    # Every permission tool other than the read-only-by-default http_request is mutating.
    for name in MUTATING_PERMISSION_TOOLS:
        assert (specs[name].mutating if name in specs else declared.get(name)), name
    # The allowlist stays honest: its members exist and are not silently mutating-flagged.
    assert set(_OWN_GATE_SENDERS) <= in_profiles
