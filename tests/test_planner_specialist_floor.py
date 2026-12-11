"""BUG-07 (Iter39): per-intent budget floor of specialist verification profiles.

Contract (planner/iterative.py `intent_budget_floor`, owned by planner decision validation):
a tool-using intent on a specialist verification profile is raised to at least 12 steps and
16 tool calls, capped at the loop's per-intent maxima and the run's remaining budgets; other
profiles keep the run floor; a run floor of 0 turns the floor off. Observable failure when it
breaks: a specialist worker given 8 calls spends them on prior_intent_refs and baselines and
stops with WORKER_BUDGET_EXHAUSTED_BEFORE_BASELINE before any verifier call
(r9_sqli_consult_appno_v2, under the intent-lineage presets' 4-step / 6-call run floor).
"""

import json

import pytest

from base_harness.config import LoopLimits
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.planner.iterative import (
    SPECIALIST_MIN_INTENT_STEPS,
    SPECIALIST_MIN_INTENT_TOOL_CALLS,
    SPECIALIST_VERIFICATION_PROFILES,
    intent_budget_floor,
)
from base_harness.tools import ToolRegistry
from base_harness.types import (
    ExplorationState,
    ObjectiveSpec,
    RunConstraints,
    ToolSpec,
    fit_intents_to_budget,
)
from base_harness.worker_profiles import load_snapshot

SPECIALISTS = ("sqli_proof", "bola_idor", "xss_proof", "file_download_proof", "pentest_oracle")
# The run floor of the intent-lineage experiment presets (experiments/*-intent-lineage.json).
PRESET_FLOOR = RunConstraints(min_intent_steps=4, min_intent_tool_calls=6)


def _planner(loop_limits: LoopLimits) -> Planner:
    registry = ToolRegistry()
    registry.register_all(
        ToolSpec(name, name, {"type": "object"}, lambda _args, _ctx: "ok")
        for name in ("http_request", "read_file")
    )
    return Planner(ScriptedClient([]), registry, snapshot=load_snapshot(),
                   loop_limits=loop_limits)


def _intent(identifier: str, profile_id: str, max_steps: int, max_tool_calls: int) -> dict:
    return {
        "id": identifier, "intent": f"Verify {identifier}", "task": f"Do {identifier}",
        "instructions": f"Specialist for {identifier}", "profile_id": profile_id,
        "max_steps": max_steps, "max_tool_calls": max_tool_calls,
    }


def _budgets(planner: Planner, constraints: RunConstraints, *intents: dict, **remaining):
    decision = planner.parse_decision(
        ObjectiveSpec("Verify", constraints=constraints),
        json.dumps({"action": "continue", "summary": "go", "intents": list(intents)}),
        **remaining,
    )
    return {item.id: (item.max_steps, item.max_tool_calls) for item in decision.intents}


def test_specialist_set_and_floor_values_are_the_bug07_contract():
    assert frozenset(SPECIALISTS) == SPECIALIST_VERIFICATION_PROFILES
    assert (SPECIALIST_MIN_INTENT_STEPS, SPECIALIST_MIN_INTENT_TOOL_CALLS) == (12, 16)
    # Every specialist profile ships with public tools, so the floor reaches it.
    profiles = load_snapshot().profiles
    assert all(profiles[name].allowed_tools for name in SPECIALISTS)


@pytest.mark.parametrize("profile_id", SPECIALISTS)
def test_specialist_eight_call_budget_is_raised_to_sixteen(profile_id):
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("spec", profile_id, 8, 8),
        # Paired control: a general intent under the same run floor keeps the planner's budget.
        _intent("gen", "general", 8, 8),
    )
    assert budgets["spec"] == (12, 16)
    assert budgets["gen"] == (8, 8)


def test_non_specialist_keeps_the_run_floor_and_larger_budgets_are_kept():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("gen", "general", 2, 3),
        _intent("big", "sqli_proof", 20, 30),
    )
    assert budgets["gen"] == (4, 6)  # the run floor, not the specialist one
    assert budgets["big"] == (20, 30)  # the floor only raises


def test_run_floor_above_the_specialist_floor_wins():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, RunConstraints(min_intent_steps=20, min_intent_tool_calls=24),
        _intent("spec", "sqli_proof", 8, 8),
    )
    assert budgets["spec"] == (20, 24)


def test_loop_limits_below_the_specialist_floor_cap_it():
    planner = _planner(LoopLimits(max_steps=10, max_tool_calls=12))
    budgets = _budgets(
        planner, RunConstraints(min_intent_steps=4, min_intent_tool_calls=6),
        _intent("spec", "bola_idor", 2, 3),
    )
    assert budgets["spec"] == (10, 12)


def test_tail_intent_is_capped_at_the_remaining_run_budget_and_still_runs():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("tail", "sqli_proof", 4, 5),
        remaining_steps=9, remaining_tool_calls=10,
    )
    # min(16, loop 60, remaining 10) calls and min(12, loop 40, remaining 9) steps.
    assert budgets["tail"] == (9, 10)
    # The engine's aggregate fit keeps it whole: no clamp, no drop, no deadlock.
    decision = planner.parse_decision(
        ObjectiveSpec("Verify", constraints=PRESET_FLOOR),
        json.dumps({"action": "continue", "summary": "go",
                    "intents": [_intent("tail", "sqli_proof", 4, 5)]}),
        remaining_steps=9, remaining_tool_calls=10,
    )
    fit = fit_intents_to_budget(
        decision.intents, remaining_intents=1, remaining_steps=9, remaining_tool_calls=10,
    )
    assert [item.id for item in fit.kept] == ["tail"] and not fit.adjusted


def test_remaining_budget_defaults_to_the_run_totals_minus_state_use():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    constraints = RunConstraints(
        min_intent_steps=4, min_intent_tool_calls=6, max_total_steps=30, max_total_tool_calls=60,
    )
    decision = planner.parse_decision(
        ObjectiveSpec("Verify", constraints=constraints),
        json.dumps({"action": "continue", "summary": "go",
                    "intents": [_intent("spec", "xss_proof", 3, 3)]}),
        ExplorationState(run_id="r", steps_used=22, tool_calls_used=49),
    )
    # 8 steps and 11 tool calls left: the specialist floor stops there.
    assert (decision.intents[0].max_steps, decision.intents[0].max_tool_calls) == (8, 11)


def test_remaining_below_the_run_floor_keeps_the_existing_run_floor():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("spec", "file_download_proof", 1, 1),
        remaining_steps=2, remaining_tool_calls=3,
    )
    # Unchanged pre-BUG-07 behaviour: the run floor; the engine fit clamps to what remains.
    assert budgets["spec"] == (4, 6)


def test_zero_run_floor_turns_the_specialist_floor_off():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, RunConstraints(min_intent_steps=0, min_intent_tool_calls=0),
        _intent("spec", "pentest_oracle", 8, 8),
    )
    assert budgets["spec"] == (8, 8)
    # Per dimension: steps off, tool calls on.
    budgets = _budgets(
        planner, RunConstraints(min_intent_steps=0, min_intent_tool_calls=6),
        _intent("spec", "pentest_oracle", 8, 8),
    )
    assert budgets["spec"] == (8, 16)


def test_tool_free_specialist_intent_is_not_floored():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(planner, PRESET_FLOOR, _intent("free", "sqli_proof", 2, 0))
    assert budgets["free"] == (2, 0)


def test_intent_budget_floor_helper():
    loop = LoopLimits(max_steps=40, max_tool_calls=60)
    floor = lambda profile, steps, calls: intent_budget_floor(  # noqa: E731
        profile, PRESET_FLOOR, loop, remaining_steps=steps, remaining_tool_calls=calls,
    )
    assert floor("sqli_proof", 100, 100) == (12, 16)
    assert floor("general", 100, 100) == (4, 6)
    assert floor("sqli_proof", 0, 0) == (4, 6)
    assert floor("sqli_proof", -5, -5) == (4, 6)


def test_bola_candidate_bound_stage_keeps_the_run_floor():
    # A BOLA-candidate-bound stage worker is sized by the harness (8/8 read case, up to three
    # per round: tests/test_bola_distinct_queue.py); a free bola_idor intent is floored.
    loop = LoopLimits(max_steps=40, max_tool_calls=60)
    assert intent_budget_floor(
        "bola_idor", PRESET_FLOOR, loop, remaining_steps=100, remaining_tool_calls=100,
        harness_sized=True,
    ) == (4, 6)
    assert intent_budget_floor(
        "bola_idor", PRESET_FLOOR, loop, remaining_steps=100, remaining_tool_calls=100,
    ) == (12, 16)
