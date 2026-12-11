"""BOLA profile selection and complete worker instruction loading."""

import json

import pytest

from base_harness.app import _profile_instructions, _task_tooling
from base_harness.config import LoopLimits, PolicyConfig, ToolLimits
from base_harness.errors import PlannerError
from base_harness.planner.iterative import decision_schema
from base_harness.planner.planning import Planner
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolSpec
from base_harness.worker_profiles import ROOT, load_snapshot, select_profile

# Expected stage -> pin tool assignment (planner-owned; independent literal, not imported).
DISCOVERY_STAGE_TOOLS = {
    "list": "bola_seed_account_list",
    "detail": "bola_seed_account_detail",
    "transactions": "bola_seed_account_transactions",
    "inquiry_list": "bola_seed_inquiry_list",
    "inquiry_family": "bola_pin_inquiry_family",
}


def _catalog() -> ToolRegistry:
    catalog = ToolRegistry()
    catalog.register_all(
        [
            ToolSpec(name, name, {"type": "object"}, lambda args, ctx: None)
            for name in ("http_request", "bola_verify_case", "report_finding", "unrelated")
        ]
    )
    return catalog


def test_bola_profile_is_selectable_by_both_planners_and_narrows_tools():
    catalog = _catalog()
    profile = select_profile("bola_idor")
    plan_items = Planner(None, catalog)._schema()["properties"]["tasks"]["items"]
    intent_items = decision_schema(catalog, LoopLimits(), 1)["properties"]["intents"]["items"]
    assert "bola_idor" in plan_items["properties"]["profile_id"]["enum"]
    assert "bola_idor" in intent_items["properties"]["profile_id"]["enum"]
    item = {
        "id": "case", "task": "Check object access", "instructions": "Use two accounts",
        "tools": ["http_request", "bola_verify_case", "unrelated"],
        "max_steps": 3, "max_tool_calls": 3, "profile_id": "bola_idor",
    }
    # G-2: tools outside the profile are rejected for reassignment, not silently dropped.
    with pytest.raises(PlannerError, match="tools not allowed by profile bola_idor: unrelated"):
        Planner(None, catalog).parse("BOLA check", json.dumps({"tasks": [item]}))
    item["tools"] = ["http_request", "bola_verify_case"]
    planned = Planner(None, catalog).parse("BOLA check", json.dumps({"tasks": [item]}))
    assert planned.tasks[0].profile_id == "bola_idor"
    assert profile.tools_for(planned.tasks[0].tools) == ("http_request", "bola_verify_case")
    assert profile.tools_for(("unrelated",)) == ()


def test_bola_worker_instructions_load_without_loss():
    profile = select_profile("bola_idor")
    source = (ROOT / "skills" / profile.skill_paths[0]).read_text(encoding="utf-8")
    assert _profile_instructions(profile) == (source.removesuffix("\n"),)
    for requirement in (
        "Trust boundary", "request order for a read case", "request order for a change case",
        "AUTHENTICATION_UNVERIFIED", "only REVIEW", "Write the report and final summary in Korean",
        "Do not claim to have performed a cross request",
    ):
        assert requirement.lower() in source.lower()


def test_planned_bola_catalog_grants_account_handoff_only_when_the_task_lists_it():
    """BUG-15: a task's own tool list decides; a task that omits handoff does not get it back,
    and a task that lists it does (the profile allows it)."""
    auth, traffic = AuthContextStore(), TransactionStore()
    catalog = ToolRegistry()
    catalog.register(ToolSpec("http_request", "read", {"type": "object"}, lambda *_: "read"))
    catalog.register(auth_context_handoff_tool(auth, traffic))
    plan = Planner(None, catalog).parse(
        "BOLA check",
        json.dumps({"tasks": [
            {"id": "login", "task": "Log in and publish identity", "instructions": "owner",
             "tools": ["http_request"], "max_steps": 3, "max_tool_calls": 3,
             "profile_id": "bola_idor"},
            {"id": "case", "task": "Acquire owner context", "instructions": "owner",
             "tools": ["http_request", "auth_context_handoff"], "max_steps": 3,
             "max_tool_calls": 3, "profile_id": "bola_idor"},
        ]}),
    )
    executor = DefaultToolExecutor(
        catalog, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.test",))), ToolLimits()
    )
    snapshot = load_snapshot()
    granted = {}
    for task in plan.tasks:
        worker_catalog, _ = _task_tooling(
            snapshot, snapshot.profiles[task.profile_id], task.tools,
            task.max_tool_calls, catalog, executor,
        )
        granted[task.id] = worker_catalog.get("auth_context_handoff") is not None
    assert granted == {"login": False, "case": True}


def test_stamped_discovery_worker_catalog_is_exactly_the_stage_tools():
    """T17: a harness-stamped stage intent gets its tuple and no other stage's seed tool."""
    stage_names = {"http_request", "http_send", "auth_context_handoff", "bola_verify_case",
                   *DISCOVERY_STAGE_TOOLS.values()}
    catalog = ToolRegistry()
    catalog.register_all(
        ToolSpec(name, name, {"type": "object"}, lambda *_: None) for name in sorted(stage_names)
    )
    executor = DefaultToolExecutor(
        catalog, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.test",))), ToolLimits()
    )
    snapshot = load_snapshot()
    profile = snapshot.profiles["bola_idor"]
    for phase, seed_tool in DISCOVERY_STAGE_TOOLS.items():
        stamped = ("http_request", "auth_context_handoff", seed_tool)
        worker_catalog, _ = _task_tooling(
            snapshot, profile, stamped, 10, catalog, executor, derive_from_profile=True,
        )
        assert set(worker_catalog.names()) == set(stamped) & set(catalog.names()), phase
        assert "http_send" not in worker_catalog.names()
        for other in set(DISCOVERY_STAGE_TOOLS.values()) - {seed_tool}:
            assert other not in worker_catalog.names(), (phase, other)
