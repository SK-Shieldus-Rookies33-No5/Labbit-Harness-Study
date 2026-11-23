"""BOLA profile selection and complete worker instruction loading."""

import json

from base_harness.app import _profile_instructions
from base_harness.config import LoopLimits
from base_harness.planner.iterative import decision_schema
from base_harness.planner.planning import Planner
from base_harness.tools import ToolRegistry
from base_harness.types import ToolSpec
from base_harness.worker_profiles import SKILL_ROOT, select_profile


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
    planned = Planner(None, catalog).parse(
        "BOLA check",
        json.dumps({"tasks": [{
            "id": "case", "task": "Check object access", "instructions": "Use two accounts",
            "tools": ["http_request", "bola_verify_case", "unrelated"],
            "max_steps": 3, "max_tool_calls": 3, "profile_id": "bola_idor",
        }]}),
    )
    assert planned.tasks[0].profile_id == "bola_idor"
    assert profile.tools_for(planned.tasks[0].tools) == ("http_request", "bola_verify_case")
    assert profile.tools_for(("unrelated",)) == ()


def test_bola_worker_instructions_load_without_loss():
    profile = select_profile("bola_idor")
    source = (SKILL_ROOT / profile.skill_paths[0]).read_text(encoding="utf-8")
    assert _profile_instructions(profile) == (source.removesuffix("\n"),)
    for requirement in (
        "Trust boundary", "request order for a read case", "request order for a change case",
        "AUTHENTICATION_UNVERIFIED", "only REVIEW", "Write the report and final summary in Korean",
        "Do not claim to have performed a cross request",
    ):
        assert requirement.lower() in source.lower()
