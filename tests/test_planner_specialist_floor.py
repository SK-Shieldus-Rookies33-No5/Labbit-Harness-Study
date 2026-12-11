"""BUG-07 (Iter39): per-intent budget floor of specialist verification profiles.

Contract (planner/iterative.py `intent_budget_floor` and `raise_to_budget_floors`, owned by
planner decision validation): a tool-using intent on a specialist verification profile is raised
to at least 12 steps and 16 tool calls; other profiles keep the run floor; a run floor of 0 turns
the floor off. Every floor is min(floor, loop limit, remaining), and the raises of one round share
the headroom its requested budgets leave, so raising never pushes the round's sum(max_steps) or
sum(max_tool_calls) above the remaining budget (BUG-07 review BLOCKs 1 and 2). Observable
failure when it breaks: a specialist worker given 8 calls spends them on prior_intent_refs and
baselines and stops with WORKER_BUDGET_EXHAUSTED_BEFORE_BASELINE before any verifier call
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


@pytest.mark.parametrize("profile_id", ("file_download_proof", "general"))
def test_remaining_below_the_run_floor_clamps_strictly_to_what_remains(profile_id):
    # BLOCK 1: 2 steps / 3 calls left under the 4/6 run floor. The floor is
    # min(floor, loop limit, remaining), for the run floor as for the specialist one.
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("spec", profile_id, 1, 1),
        remaining_steps=2, remaining_tool_calls=3,
    )
    assert budgets["spec"] == (2, 3)
    steps, calls = budgets["spec"]
    assert steps <= 2 and calls <= 3


def test_requested_budget_at_or_below_remaining_is_kept_in_a_tight_tail():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("spec", "sqli_proof", 2, 2),
        remaining_steps=2, remaining_tool_calls=3,
    )
    assert budgets["spec"] == (2, 3)  # raised to what remains, not past it


def test_contested_specialist_round_never_oversubscribes_remaining_calls():
    # BLOCK 2: two specialists, 20 calls left. Raising each to 16 alone would ask for 32.
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("first", "sqli_proof", 8, 8),
        _intent("second", "xss_proof", 8, 8),
        remaining_steps=30, remaining_tool_calls=20,
    )
    assert sum(calls for _, calls in budgets.values()) <= 20
    assert sum(steps for steps, _ in budgets.values()) <= 30
    # The 4 spare calls and 14 spare steps go in decision order; nothing is lowered.
    assert budgets == {"first": (12, 12), "second": (12, 8)}
    # The engine's aggregate fit then keeps both whole: no clamp, no drop.
    decision = planner.parse_decision(
        ObjectiveSpec("Verify", constraints=PRESET_FLOOR),
        json.dumps({"action": "continue", "summary": "go", "intents": [
            _intent("first", "sqli_proof", 8, 8), _intent("second", "xss_proof", 8, 8),
        ]}),
        remaining_steps=30, remaining_tool_calls=20,
    )
    fit = fit_intents_to_budget(
        decision.intents, remaining_intents=2, remaining_steps=30, remaining_tool_calls=20,
    )
    assert [item.id for item in fit.kept] == ["first", "second"] and not fit.adjusted


def test_contested_round_with_room_for_both_floors_raises_both():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("first", "sqli_proof", 8, 8),
        _intent("second", "bola_idor", 8, 8),
        remaining_steps=24, remaining_tool_calls=32,
    )
    assert budgets == {"first": (12, 16), "second": (12, 16)}


def test_contested_round_gives_every_intent_its_run_floor_before_specialist_raises():
    # 10 calls left for a specialist and a general intent that each ask for 1: the run floor
    # (6) of both comes before the specialist part, so the general intent is not starved.
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("spec", "sqli_proof", 1, 1),
        _intent("gen", "general", 1, 1),
        remaining_steps=40, remaining_tool_calls=10,
    )
    assert budgets["spec"][1] + budgets["gen"][1] <= 10
    assert budgets == {"spec": (12, 6), "gen": (4, 4)}


def test_tool_free_intents_count_against_the_round_steps():
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("free", "general", 6, 0),
        _intent("spec", "sqli_proof", 2, 2),
        remaining_steps=10, remaining_tool_calls=20,
    )
    assert budgets == {"free": (6, 0), "spec": (4, 16)}


def test_requests_above_remaining_are_kept_and_not_raised_further():
    # Values only rise: a decision that already asks for more than remains is left as asked
    # (the engine's aggregate fit clamps it); the floor adds nothing on top.
    planner = _planner(LoopLimits(max_steps=40, max_tool_calls=60))
    budgets = _budgets(
        planner, PRESET_FLOOR,
        _intent("first", "sqli_proof", 12, 16),
        _intent("second", "xss_proof", 8, 8),
        remaining_steps=40, remaining_tool_calls=20,
    )
    assert budgets == {"first": (12, 16), "second": (12, 8)}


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
    # min(floor, loop limit, remaining), for the run floor too (BLOCK 1).
    assert floor("sqli_proof", 2, 3) == (2, 3)
    assert floor("general", 2, 3) == (2, 3)
    assert floor("sqli_proof", 0, 0) == (0, 0)
    assert floor("sqli_proof", -5, -5) == (0, 0)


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
