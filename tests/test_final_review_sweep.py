"""ENH-02: the pre-Judge final REVIEW sweep, connected to the ENH-01 retry queue.

Contract owners: `base_harness.retry_requests` (which open requests are worth a sweep:
`sweep_candidates`, `resolvable`, the budget retry's hint floor, the retries-only rule) and
`base_harness.engine.runtime` (the one-shot latch on the planner's COMPLETE, the sweep rounds
and how they end). Users covered where they apply it: `RunConstraints` and both input parsers
(`max_final_review_sweep_rounds`) and the lineage payload
(`lineage_unresolved.final_review_sweep`).

What a failure means for a user: a REVIEW whose precondition was met later goes to the Judge
without its retry; or a run that had nothing to retry spends rounds on a sweep, runs new work
inside it, retries past the ENH-01 caps, or reports the outcome of the COMPLETE that started
the sweep instead of the one that ended it.

Expected values are written here from the ENH-02 brief (0..2 rounds, default 1, lineage mode
only, the condition each retry reason names) and from the inputs of each test; none is read
back from the code under test. Scripted models and a scripted worker only: nothing here is
provider verification, and no SQLite restore is involved (the sweep state is not stored).
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import lineage_fakes as fx
import pytest
from test_intent_lineage_integration import (
    SKIPPED,
    TARGET,
    Outcome,
    ScriptWorker,
    _engine_run,
    _intent,
)
from test_retry_requests import (
    LEGACY_UNRESOLVED_KEYS,
    NO_FLOOR,
    A,
    _asking,
    _decision,
    _finding,
    _plan,
    _round6_ledger,
    _summary,
    _task,
)

from base_harness import retry_requests as rr
from base_harness.intent_context import LineageContractError
from base_harness.planner import Planner, iterative, lineage_payload
from base_harness.retry_requests import (
    RetryRejection,
    RetryState,
    build_retry_ledger,
    check_retries,
    resolvable,
    sweep_candidates,
    unchanged_retries,
    without_rejected_retries,
)
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.server import api
from base_harness.settlement import SettlementStore
from base_harness.types import (
    EngineEventType,
    Finding,
    LoginResult,
    PlannerAction,
    RunConstraints,
    Verdict,
    to_jsonable,
)

STARTED = EngineEventType.FINAL_REVIEW_SWEEP_STARTED.value
FINISHED = EngineEventType.FINAL_REVIEW_SWEEP_FINISHED.value
KEY = "max_final_review_sweep_rounds"


# =========================================================================== constraint


def test_the_sweep_defaults_to_one_round_and_stays_out_of_serialized_bytes():
    assert RunConstraints().max_final_review_sweep_rounds == 1
    assert KEY not in to_jsonable(RunConstraints())
    assert to_jsonable(RunConstraints(max_final_review_sweep_rounds=0))[KEY] == 0
    assert to_jsonable(RunConstraints(max_final_review_sweep_rounds=2))[KEY] == 2


@pytest.mark.parametrize("value", [-1, 3, True, 1.0, "1", None])
def test_a_sweep_round_count_outside_zero_to_two_is_refused_everywhere(value, tmp_path):
    with pytest.raises(ValueError, match=f"{KEY} must be an integer in 0..2"):
        RunConstraints(**{KEY: value})
    with pytest.raises(api._HttpApiError) as caught:
        api._parse_constraints({KEY: value})
    assert (caught.value.status, caught.value.code) == (400, "invalid_constraints")
    with pytest.raises(ExperimentError):
        load_experiment(_plan(tmp_path, {KEY: value}))


def test_both_parsers_accept_the_sweep_rounds_and_the_plan_round_trips(tmp_path):
    assert api._parse_constraints({KEY: 2}).max_final_review_sweep_rounds == 2
    assert api._parse_constraints({KEY: 0}).max_final_review_sweep_rounds == 0
    assert api._parse_constraints({}) == RunConstraints()
    default = load_experiment(_plan(tmp_path, {}))
    assert default.constraints.max_final_review_sweep_rounds == 1
    assert KEY not in default.to_dict()["budgets"]
    for value in (0, 2):
        document = load_experiment(_plan(tmp_path, {KEY: value})).to_dict()
        assert document["budgets"][KEY] == value
        path = tmp_path / f"export-{value}.json"
        path.write_text(json.dumps(document))
        assert load_experiment(path).to_dict() == document


# =========================================================================== resolvability

# The source of every pure case: intent a1 with 8 steps and 16 tool calls on URL, profile
# "general", scheduled in round 1.


def _asks(reason: str, hint: dict[str, Any] | None = None, *, source=A, **caps: Any):
    """A ledger in which `source` asked for a retry for `reason` in round 1."""
    return build_retry_ledger(
        [_decision(1, source)], [_summary(source.id, 1, _finding(reason=reason, hint=hint))],
        max_per_reason=1, max_per_target=3, **caps,
    )


def _facts(ledger, **values: Any) -> rr.SweepFacts:
    base: dict[str, Any] = dict(
        sources=ledger.tasks, remaining_steps=100, remaining_tool_calls=100,
        max_intent_steps=ledger.max_intent_steps,
        max_intent_tool_calls=ledger.max_intent_tool_calls,
    )
    base.update(values)
    return rr.SweepFacts(**base)


def _entry(ledger, intent_id: str = "a1"):
    entry = ledger.entry(intent_id)
    assert entry is not None
    return entry


@pytest.mark.parametrize(("steps", "tools", "expected"), [
    (8, 16, False),     # exactly what the source had: nothing larger can be given
    (9, 16, True),      # one more step
    (8, 17, True),      # one more tool call
    (3, 10, False),     # less than the source in both
    (0, 100, False),    # no step left for any intent
])
def test_a_budget_request_is_resolvable_only_when_the_run_can_give_more(steps, tools, expected):
    ledger = _asks("budget_exhausted")
    facts = _facts(ledger, remaining_steps=steps, remaining_tool_calls=tools)
    assert resolvable(_entry(ledger), facts) is expected


@pytest.mark.parametrize(("hint", "caps", "steps", "tools", "expected"), [
    # The worker said 40 tool calls; the per-intent maximum is 64, so 40 is the floor.
    ({"min_tool_calls": 40}, (12, 64), 12, 39, False),
    ({"min_tool_calls": 40}, (12, 64), 12, 40, True),
    # The per-intent maximum is 32: the floor is capped there, and 32 is more than 16.
    ({"min_tool_calls": 40}, (12, 32), 12, 31, False),
    ({"min_tool_calls": 40}, (12, 32), 12, 100, True),
    # A step floor of 10 under a maximum of 12.
    ({"min_steps": 10}, (12, 64), 9, 100, False),
    ({"min_steps": 10}, (12, 64), 10, 100, True),
    # The maximum equals what the source had in both dimensions: nothing larger exists.
    ({"min_tool_calls": 40}, (8, 16), 100, 100, False),
])
def test_a_budget_request_must_also_reach_the_hint_floor(hint, caps, steps, tools, expected):
    ledger = _asks(
        "budget_exhausted", hint, max_intent_steps=caps[0], max_intent_tool_calls=caps[1])
    facts = _facts(ledger, remaining_steps=steps, remaining_tool_calls=tools)
    assert resolvable(_entry(ledger), facts) is expected


@pytest.mark.parametrize(("profiles", "expected"), [
    (frozenset({"general"}), False),                    # only the source's own profile
    (frozenset({"general", "sqli_proof"}), True),
    (frozenset(), False),
    (None, False),                                      # a planner without a snapshot
])
def test_a_profile_request_needs_another_profile_in_the_snapshot(profiles, expected):
    ledger = _asks("wrong_profile", {"recommended_profile": "sqli_proof"})
    assert resolvable(_entry(ledger), _facts(ledger, profiles=profiles)) is expected


@pytest.mark.parametrize(("finished", "logins", "shareable", "expected"), [
    # login1 logged in after a1 finished and is shareable.
    ({"a1": 0, "login1": 1}, {"login1"}, {"login1": 2}, True),
    # The login ran before the source: that session is the one that expired.
    ({"login1": 0, "a1": 1}, {"login1"}, {"login1": 1}, False),
    # A later login the retry cannot name (not a shareable record).
    ({"a1": 0, "login1": 1}, {"login1"}, {}, False),
    # A later shareable intent that did not log in.
    ({"a1": 0, "other1": 1}, set(), {"other1": 2}, False),
    # The source's own login is not a new input.
    ({"a1": 0}, {"a1"}, {"a1": 1}, False),
])
def test_a_session_request_needs_a_later_shareable_login(finished, logins, shareable, expected):
    ledger = _asks("auth_expired")
    facts = _facts(ledger, finished=finished, logins=frozenset(logins), shareable=shareable)
    assert resolvable(_entry(ledger), facts) is expected


def test_a_login_the_source_already_referenced_does_not_resolve_a_session_request():
    source = _task("a1", prior_intent_refs=("login1",))
    ledger = _asks("auth_expired", source=source)
    facts = _facts(
        ledger, finished={"a1": 0, "login1": 1}, logins=frozenset({"login1"}),
        shareable={"login1": 2})
    assert resolvable(_entry(ledger), facts) is False


@pytest.mark.parametrize(("shareable", "expected"), [
    ({"seed2": 2}, True),               # produced in a later round than the request (1)
    ({"seed1": 1}, False),              # same round as the request
    ({"a1": 1}, False),                 # only the source itself
    ({}, False),
])
def test_a_precondition_request_needs_a_shareable_intent_of_a_later_round(shareable, expected):
    ledger = _asks("precondition_missing", {"precondition": "seed-account"})
    assert resolvable(_entry(ledger), _facts(ledger, shareable=shareable)) is expected


def test_an_intent_the_source_already_named_does_not_resolve_a_precondition_request():
    source = _task("a1", prior_intent_refs=("seed2",))
    ledger = _asks("precondition_missing", source=source)
    assert resolvable(_entry(ledger), _facts(ledger, shareable={"seed2": 2})) is False
    assert resolvable(_entry(ledger), _facts(ledger, shareable={"seed2": 2, "seed3": 3})) is True


# =========================================================================== candidates


def _projection(*visible: str, withheld: tuple[str, ...] = ()) -> rr.RetryProjection:
    return rr.RetryProjection(
        rows=(), total=0, withheld=frozenset(withheld), visible=frozenset(visible))


URL_B = "https://bank.example/api/transfer"
URL_C = "https://bank.example/api/profile"
URL_D = "https://bank.example/api/export"


def _four_states():
    """a1 is open; b1 was retried; c1 was resolved by a decided result; d1 has no retry left."""
    b1, c1, d1 = (_task("b1", target=URL_B), _task("c1", target=URL_C), _task("d1", target=URL_D))
    b2 = _task("b2", target=URL_B, retry_of="b1", max_tool_calls=32)
    c2 = _task("c2", target=URL_C, instructions="another way")
    d2 = _task("d2", target=URL_D, retry_of="d1", max_tool_calls=32)
    asks = lambda task: _summary(  # noqa: E731
        task.id, 1, _finding(reason="budget_exhausted", target=task.target))
    return build_retry_ledger(
        [_decision(1, A, b1, c1, d1), _decision(2, b2, c2, d2)],
        [asks(A), asks(b1), asks(c1), asks(d1),
         _summary("b2", 2, _finding(Verdict.REVIEW, target=URL_B)),
         _summary("c2", 2, _finding(Verdict.PASS, target=URL_C)),
         # The retry of d1 asks again for the same reason: the per-reason cap of 1 is spent.
         replace(asks(d2), round_index=2)],
        max_per_reason=1, max_per_target=3,
    )


def test_only_active_disclosed_resolvable_requests_are_sweep_candidates():
    ledger = _four_states()
    assert {item.request.source_intent_id: item.state for item in ledger.entries} == {
        "a1": RetryState.ACTIVE, "b1": RetryState.RETRIED, "c1": RetryState.RESOLVED,
        "d1": RetryState.RETRIED, "d2": RetryState.CAP_EXHAUSTED,
    }
    everything = _projection("a1", "b1", "c1", "d1", "d2")
    facts = _facts(ledger)
    assert [item.request.source_intent_id
            for item in sweep_candidates(ledger, everything, facts)] == ["a1"]
    # The same request, when the round withholds it or does not show its source as a record.
    assert sweep_candidates(ledger, _projection("a1", withheld=("a1",)), facts) == ()
    assert sweep_candidates(ledger, _projection("b1"), facts) == ()
    # ... or when nothing larger can be given any more.
    spent = _facts(ledger, remaining_steps=8, remaining_tool_calls=16)
    assert sweep_candidates(ledger, everything, spent) == ()


def test_a_run_without_requests_has_no_sweep_candidates():
    quiet = build_retry_ledger(
        [_decision(1, A)], [_summary("a1", 1, _finding(Verdict.REVIEW))],   # a terminal REVIEW
        max_per_reason=1, max_per_target=3)
    assert sweep_candidates(quiet, _projection("a1"), _facts(quiet)) == ()


def test_sweep_facts_come_from_the_round_snapshot_and_the_summaries():
    ledger, state = _round6_ledger()            # r5_params_notices asked: precondition_missing
    round_input, *_ = fx.issue(fx.round6_records(), for_round=6)
    facts = rr.build_sweep_facts(
        ledger, round_input, state.summaries, remaining_steps=7, remaining_tool_calls=9,
        profiles={"general", "sqli_proof"})
    # r5_export was skipped, so it is not a record a retry may name.
    assert dict(facts.shareable) == {"r3_recon_notices": 3, "r5_params_notices": 5}
    assert dict(facts.finished) == {"r3_recon_notices": 0, "r5_params_notices": 1}
    assert (facts.remaining_steps, facts.remaining_tool_calls, facts.logins) == (7, 9, frozenset())
    assert facts.profiles == frozenset({"general", "sqli_proof"})
    # No shareable intent of a round after 5 exists yet: the request is not worth a sweep.
    projection = rr.retry_projection(ledger, round_input)
    assert sweep_candidates(ledger, projection, facts) == ()
    logged_in = replace(fx.R3_SUMMARY, login_results=(LoginResult("account-1", True),
                                                      LoginResult("account-2", False)))
    failed_only = replace(fx.R5_SUMMARY, login_results=(LoginResult("account-1", False),))
    assert rr.build_sweep_facts(
        ledger, round_input, (logged_in, failed_only), remaining_steps=1,
        remaining_tool_calls=1, profiles=None,
    ).logins == frozenset({"r3_recon_notices"})


# =========================================================================== hint floor


@pytest.mark.parametrize(("caps", "retry_calls", "accepted"), [
    ((12, 64), 17, False),      # 16 -> 17 against a hint of 40
    ((12, 64), 39, False),
    ((12, 64), 40, True),
    ((12, 32), 31, False),      # the floor is min(40, 32)
    ((12, 32), 32, True),
    ((None, None), 17, True),   # a caller that knows no per-intent maximum enforces no floor
])
def test_a_budget_retry_reaches_the_hint_floor_capped_at_the_intent_maximum(
        caps, retry_calls, accepted):
    ledger = _asks(
        "budget_exhausted", {"min_tool_calls": 40},
        max_intent_steps=caps[0], max_intent_tool_calls=caps[1])
    retry = _task("a2", retry_of="a1", max_tool_calls=retry_calls)
    expected = () if accepted else ((0, RetryRejection.UNCHANGED),)
    assert check_retries([retry], ledger) == expected


def test_a_step_floor_applies_to_a_retry_that_only_raised_tool_calls():
    ledger = _asks(
        "budget_exhausted", {"min_steps": 10}, max_intent_steps=12, max_intent_tool_calls=64)
    more_calls = _task("a2", retry_of="a1", max_tool_calls=17)             # still 8 steps
    assert check_retries([more_calls], ledger) == ((0, RetryRejection.UNCHANGED),)
    assert check_retries([replace(more_calls, max_steps=10)], ledger) == ()


def test_the_floor_is_compared_again_on_the_fitted_budget():
    ledger = _asks(
        "budget_exhausted", {"min_tool_calls": 40}, max_intent_steps=12,
        max_intent_tool_calls=64)
    planned = _task("a2", retry_of="a1", max_tool_calls=40)
    assert unchanged_retries([planned], ledger) == ()
    # The round's budget fit left it 20 tool calls: more than the source, below the floor.
    assert unchanged_retries([replace(planned, max_tool_calls=20)], ledger) == (
        ("a2", RetryRejection.UNCHANGED),)


def test_a_reason_other_than_budget_has_no_floor():
    ledger = _asks(
        "wrong_profile", {"min_tool_calls": 40}, max_intent_steps=12, max_intent_tool_calls=64)
    assert rr.budget_floor(_entry(ledger).request, ledger) == (0, 0)
    assert check_retries([_task("a2", retry_of="a1", profile_id="sqli_proof")], ledger) == ()


# =========================================================================== retries only


def test_a_sweep_round_refuses_every_intent_without_retry_of_and_keeps_the_retry():
    ledger = _asks("budget_exhausted")
    retry = _task("a2", retry_of="a1", max_tool_calls=32)
    other = _task("n2", target=URL_B, instructions="something new")
    assert check_retries([other, retry], ledger, retries_only=True) == (
        (0, RetryRejection.SWEEP_RETRIES_ONLY),)
    # Outside a sweep the same batch is accepted whole.
    assert check_retries([other, retry], ledger) == ()
    assert RetryRejection.SWEEP_RETRIES_ONLY.value == "retry_sweep_only"
    assert rr.retry_skip_detail(RetryRejection.SWEEP_RETRIES_ONLY) == "retry_of:retry_sweep_only"
    assert "retry_of" in rr.RETRY_REJECTION_HINTS[RetryRejection.SWEEP_RETRIES_ONLY]


def test_the_sweep_filter_drops_a_non_retry_with_its_own_permission_request():
    ledger = _asks("budget_exhausted")
    retry = _task("a2", retry_of="a1", max_tool_calls=32)
    other = _task("n2", target=URL_B, instructions="something new")
    decision = replace(
        _decision(2, other, retry),
        permission_requests=({"url": "n"}, {"url": "a"}, {"url": "both"}),
        permission_intents={0: ("n2",), 1: ("a2",), 2: ("n2", "a2")},
    )
    result = without_rejected_retries(decision, ledger, retries_only=True)
    assert result.refused == (("n2", RetryRejection.SWEEP_RETRIES_ONLY),)
    assert [task.id for task in result.decision.intents] == ["a2"]
    assert result.decision.permission_requests == ({"url": "a"}, {"url": "both"})
    assert dict(result.decision.permission_intents) == {0: ("a2",), 1: ("a2",)}
    assert result.kept_requests == (1, 2)


# =========================================================================== lineage payload


def test_the_sweep_marker_has_three_fixed_keys_and_bounded_integers():
    assert rr.sweep_marker(1, 0) == {"active": True, "round": 1, "rounds_left": 0}
    assert rr.sweep_marker(1, 1) == {"active": True, "round": 1, "rounds_left": 1}
    assert rr.sweep_marker(2, 0) == {"active": True, "round": 2, "rounds_left": 0}
    for round_number, rounds_left in ((0, 0), (3, 0), (1, 2), (1, -1), (True, 0), ("1", 0)):
        with pytest.raises(ValueError):
            rr.sweep_marker(round_number, rounds_left)


def _unresolved(ledger, **extra: Any) -> dict[str, Any]:
    round_input, *_ = fx.issue(fx.round6_records(), for_round=6)
    return lineage_payload.decide_segment(
        round_input, {}, guidance="g", retry_requests=ledger, **extra)["lineage_unresolved"]


def test_a_sweep_round_adds_the_marker_after_the_retry_request_keys():
    ledger, _ = _round6_ledger()
    plain = _unresolved(ledger)
    assert "final_review_sweep" not in plain
    swept = _unresolved(ledger, final_review_sweep={"active": True, "round": 2, "rounds_left": 0})
    assert list(swept) == [
        *LEGACY_UNRESOLVED_KEYS, "retry_requests", "retry_requests_total",
        "retry_requests_omitted", "final_review_sweep"]
    assert swept["final_review_sweep"] == {"active": True, "round": 2, "rounds_left": 0}
    assert {key: value for key, value in swept.items() if key != "final_review_sweep"} == plain


@pytest.mark.parametrize("marker", [
    {"active": True, "round": 1},                                        # a key is missing
    {"active": True, "round": 1, "rounds_left": 0, "note": "run it"},    # free text
    {"active": False, "round": 1, "rounds_left": 0},
    {"active": True, "round": 9, "rounds_left": 0},
    {"active": True, "round": "1", "rounds_left": 0},
    "active",
])
def test_the_builder_refuses_anything_but_a_sweep_marker(marker):
    ledger, _ = _round6_ledger()
    with pytest.raises(LineageContractError):
        _unresolved(ledger, final_review_sweep=marker)


# =========================================================================== engine

X, Y, Z = TARGET + "/api/x", TARGET + "/api/y", TARGET + "/api/z"


def _ask(target: str = X, reason: str = "budget_exhausted",
         hint: dict[str, Any] | None = None) -> Finding:
    return _asking(
        Finding(check="sqli", verdict=Verdict.REVIEW, title="baseline not reached",
                target=target, rationale="ran out of tool calls", reason_code="BUDGET"),
        reason, {"min_tool_calls": 4} if hint is None else hint,
    )


def _decided(target: str = X) -> Finding:
    return Finding(check="sqli", verdict=Verdict.PASS, title="no injection", target=target,
                   rationale="verified")


def _complete(outcome: str) -> dict[str, Any]:
    # RoundPlanner merges a mapping over its continue body, so this is a whole COMPLETE.
    return {"action": "complete", "proposed_outcome": outcome, "summary": "done", "intents": []}


def _retry(identifier: str, source: str, target: str = X, **fields: Any) -> dict[str, Any]:
    """A retry the ENH-01 rules accept for a budget request of a 3-step / 2-call source whose
    worker hinted 4 tool calls."""
    return _intent(identifier, target=target, retry_of=source, max_tool_calls=4, **fields)


def _sweep_events(run) -> list[tuple[str, int, dict[str, Any]]]:
    # Event data is frozen on record (a list becomes a tuple); compared here as JSON values.
    return [(event.event, event.round_index,
             {key: list(value) if isinstance(value, tuple) else value
              for key, value in event.data.items()})
            for event in run.events if event.event in (STARTED, FINISHED)]


def _actions(run) -> list[tuple[int, str, str | None, list[str]]]:
    return [(decision.round_index, decision.action.value, decision.proposed_outcome,
             [task.id for task in decision.intents])
            for decision in run.result.state.decisions]


def _marker(run, round_index: int) -> Any:
    return run.payload(round_index)["lineage_unresolved"].get("final_review_sweep")


def _outcome(run) -> tuple[str, str]:
    return (run.result.status.value, run.result.stop_reason.value)


@pytest.fixture
def settled(monkeypatch) -> list[str | None]:
    """The `planner_outcome` the engine hands the settlement: the proposed outcome of the
    COMPLETE it took as terminal. Read at this seam because the fixture objective declares no
    criteria, so its published assessment is `incomplete` whatever the planner proposed."""
    seen: list[str | None] = []
    original = SettlementStore.settle

    def spy(self, *args: Any, planner_outcome: str | None = None, **kwargs: Any):
        seen.append(planner_outcome)
        return original(self, *args, planner_outcome=planner_outcome, **kwargs)

    monkeypatch.setattr(SettlementStore, "settle", spy)
    return seen


def test_the_first_complete_with_a_resolvable_request_starts_one_sweep_round(settled):
    rounds = {
        1: [_intent("a1", target=X)],
        2: _complete("achieved"),
        3: [_retry("a3", "a1")],
        4: _complete("incomplete"),
    }
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),)),
                           "a3": Outcome(findings=(_decided(),))})
    run = _engine_run(rounds, worker, max_rounds=8, **NO_FLOOR)
    assert worker.started == ["a1", "a3"]
    # The COMPLETE of round 2 is recorded as a CONTINUE without an outcome; round 4 is terminal.
    assert _actions(run) == [
        (1, "continue", None, ["a1"]), (2, "continue", None, []),
        (3, "continue", None, ["a3"]), (4, "complete", "incomplete", []),
    ]
    assert run.result.state.decisions[1].action is PlannerAction.CONTINUE
    assert _sweep_events(run) == [
        (STARTED, 2, {"rounds": 1, "intent_ids": ["a1"]}),
        (FINISHED, 4, {"outcome": "rounds_exhausted", "rounds_used": 1}),
    ]
    # The planner sees the marker in the sweep round only, beside the same request rows.
    assert _marker(run, 2) is None and _marker(run, 4) is None
    assert _marker(run, 3) == {"active": True, "round": 1, "rounds_left": 0}
    assert [row["source_intent_id"]
            for row in run.payload(3)["lineage_unresolved"]["retry_requests"]] == ["a1"]
    # The run's outcome is the one of the COMPLETE after the sweep ("incomplete"), not the
    # "achieved" of round 2.
    assert (_outcome(run), settled) == (("completed", "planner_completed"), ["incomplete"])


def test_the_outcome_is_the_one_declared_after_the_sweep_not_before_it(settled):
    rounds = {
        1: [_intent("a1", target=X)],
        2: _complete("incomplete"),
        3: [_retry("a3", "a1")],
        4: _complete("achieved"),
    }
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),)),
                           "a3": Outcome(findings=(_decided(),))})
    run = _engine_run(rounds, worker, max_rounds=8, **NO_FLOOR)
    assert worker.started == ["a1", "a3"]
    assert _actions(run)[-1] == (4, "complete", "achieved", [])
    # The "incomplete" of round 2 did not reach the settlement.
    assert (_outcome(run), settled) == (("completed", "planner_completed"), ["achieved"])


NO_SWEEP_ROUNDS = {1: [_intent("a1", target=X)], 2: _complete("achieved")}


@pytest.mark.parametrize(("finding", "options"), [
    # Turned off.
    (_ask(), {"max_final_review_sweep_rounds": 0}),
    # Legacy mode: its schema has no retry_of, so nothing could answer the request.
    (_ask(), {"mode": "legacy"}),
    # No worker asked: a terminal REVIEW is not a candidate.
    (Finding(check="sqli", verdict=Verdict.REVIEW, title="blocked", target=X,
             rationale="WAF block"), {}),
    # The run cannot give the retry the 4 tool calls its request names.
    (_ask(), {"max_total_tool_calls": 3}),
    # Only the source's own profile could run it, and a new input is what it asks for.
    (_ask(reason="precondition_missing", hint={}), {}),
    # No room for a sweep round and the closing round within max_rounds.
    (_ask(), {"max_rounds": 3}),
], ids=["rounds_0", "legacy", "terminal_review", "budget_spent", "unresolvable", "max_rounds"])
def test_the_sweep_does_not_start_without_a_reason_or_room(finding, options):
    worker = ScriptWorker({"a1": Outcome(findings=(finding,))})
    run = _engine_run(
        NO_SWEEP_ROUNDS, worker, **{"max_rounds": 8, **NO_FLOOR, **options})
    assert worker.started == ["a1"]
    assert _sweep_events(run) == []
    assert _actions(run) == [(1, "continue", None, ["a1"]), (2, "complete", "achieved", [])]
    assert 3 not in run.model.payloads
    assert _outcome(run) == ("completed", "planner_completed")


def test_the_budget_case_starts_once_the_run_can_give_the_hinted_tool_calls():
    # The pair of "budget_spent" above: one more tool call in the run's budget.
    rounds = {**NO_SWEEP_ROUNDS, 3: _complete("achieved")}
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),))})
    run = _engine_run(rounds, worker, max_rounds=8, max_total_tool_calls=4, **NO_FLOOR)
    assert [name for name, _, _ in _sweep_events(run)] == [STARTED, FINISHED]


def test_a_sweep_round_runs_retries_only_and_never_asks_approval_for_the_rest(settled):
    seen: list[tuple[tuple[Any, ...], dict[int, tuple[str, ...]]]] = []

    def gate(requests, mapping=None):
        seen.append((tuple(requests), dict(mapping or {})))
        return True

    get_n = {"tool": "http_request", "method": "GET", "url": f"{TARGET}/n", "max_calls": 2}
    get_a = {"tool": "http_request", "method": "GET", "url": X, "max_calls": 2}
    rounds = {
        1: [_intent("a1", target=X)],
        2: _complete("achieved"),
        # n3 is new work owning request 0; a3 answers a1 and owns request 1.
        3: {"intents": [_intent("n3", target=TARGET + "/n"), _retry("a3", "a1")],
            "permission_requests": [get_n, get_a],
            "permission_intents": {"0": ["n3"], "1": ["a3"]}},
        4: _complete("achieved"),
    }
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),)),
                           "a3": Outcome(findings=(_decided(),))})
    run = _engine_run(rounds, worker, gate=gate, max_rounds=8, **NO_FLOOR)
    assert worker.started == ["a1", "a3"]
    assert [(event.intent_id, event.data["reason"]) for event in run.events_of(SKIPPED)] == [
        ("n3", "input_unavailable")]
    assert [(work.intent_id, work.reason, work.detail)
            for work in run.result.state.incomplete_work if work.intent_id == "n3"] == [
        ("n3", "input_unavailable", "retry_of:retry_sweep_only")]
    # The operator was asked for the retry's request only; n3's request never reached the gate.
    assert seen == [((get_a,), {0: ("a3",)})]
    assert (_outcome(run), settled) == (("completed", "planner_completed"), ["achieved"])


def test_the_same_intent_runs_in_the_round_after_the_sweep():
    # The pair of the skip above: outside the sweep new work is ordinary work.
    rounds = {
        1: [_intent("a1", target=X)],
        2: _complete("achieved"),
        3: [_retry("a3", "a1")],
        4: [_intent("n4", target=TARGET + "/n")],
        5: _complete("achieved"),
    }
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),)),
                           "a3": Outcome(findings=(_decided(),))})
    run = _engine_run(rounds, worker, max_rounds=8, **NO_FLOOR)
    assert worker.started == ["a1", "a3", "n4"]
    assert run.events_of(SKIPPED) == []
    assert _marker(run, 4) is None


def test_a_sweep_retry_is_charged_to_the_shared_caps(monkeypatch, settled):
    # A planner that does not apply the retry rules, so the engine gate is what is observed.
    monkeypatch.setattr(iterative, "check_retries", lambda *args, **kwargs: ())
    rounds = {
        1: [_intent("a1", target=X)],
        2: _complete("achieved"),
        3: [_retry("a3", "a1")],
        # a3 asked again for the same reason: max_retries_per_reason=1 is spent for the key.
        4: [_intent("a4", target=X, retry_of="a3", max_tool_calls=6)],
        5: _complete("incomplete"),
    }
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),)),
                           "a3": Outcome(findings=(_ask(),))})
    run = _engine_run(
        rounds, worker, max_rounds=8, max_final_review_sweep_rounds=2, **NO_FLOOR)
    assert worker.started == ["a1", "a3"]
    assert [(work.intent_id, work.detail) for work in run.result.state.incomplete_work
            if work.intent_id == "a4"] == [("a4", "retry_of:retry_cap_exhausted")]
    # Round 4 was the second sweep round; the spent request is no longer offered in it.
    assert _marker(run, 4) == {"active": True, "round": 2, "rounds_left": 0}
    assert run.payload(4)["lineage_unresolved"]["retry_requests"] == []
    assert _sweep_events(run) == [
        (STARTED, 2, {"rounds": 2, "intent_ids": ["a1"]}),
        (FINISHED, 4, {"outcome": "refused_only", "rounds_used": 2}),
    ]
    assert (_outcome(run), settled) == (("completed", "planner_completed"), ["incomplete"])


def test_the_sweep_ends_after_its_rounds_and_never_starts_twice():
    rounds = {
        1: [_intent("a1", target=X), _intent("b1", target=Y), _intent("c1", target=Z)],
        2: _complete("achieved"),
        3: [_retry("a3", "a1")],
        4: [_retry("b4", "b1", target=Y)],
        5: [_intent("n5", target=TARGET + "/n")],
        6: _complete("achieved"),
    }
    worker = ScriptWorker({
        "a1": Outcome(findings=(_ask(X),)), "b1": Outcome(findings=(_ask(Y),)),
        "c1": Outcome(findings=(_ask(Z),)),
        "a3": Outcome(findings=(_decided(X),)), "b4": Outcome(findings=(_decided(Y),)),
    })
    run = _engine_run(
        rounds, worker, max_rounds=10, max_final_review_sweep_rounds=2, max_concurrency=1,
        **NO_FLOOR)
    assert worker.started == ["a1", "b1", "c1", "a3", "b4", "n5"]
    assert (_marker(run, 3), _marker(run, 4), _marker(run, 5)) == (
        {"active": True, "round": 1, "rounds_left": 1},
        {"active": True, "round": 2, "rounds_left": 0}, None)
    assert _sweep_events(run) == [
        (STARTED, 2, {"rounds": 2, "intent_ids": ["a1", "b1", "c1"]}),
        (FINISHED, 5, {"outcome": "rounds_exhausted", "rounds_used": 2}),
    ]
    # c1 is still open and resolvable when round 6 completes, and the run ends all the same.
    assert [row["source_intent_id"]
            for row in run.payload(6)["lineage_unresolved"]["retry_requests"]] == ["c1"]
    assert _actions(run)[-1] == (6, "complete", "achieved", [])
    assert 7 not in run.model.payloads
    assert _outcome(run) == ("completed", "planner_completed")


def test_a_complete_inside_the_sweep_ends_the_run_with_its_own_outcome(settled):
    rounds = {1: [_intent("a1", target=X)], 2: _complete("achieved"), 3: _complete("incomplete")}
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),))})
    run = _engine_run(
        rounds, worker, max_rounds=8, max_final_review_sweep_rounds=2, **NO_FLOOR)
    assert worker.started == ["a1"]
    assert _sweep_events(run) == [
        (STARTED, 2, {"rounds": 2, "intent_ids": ["a1"]}),
        (FINISHED, 3, {"outcome": "planner_completed", "rounds_used": 1}),
    ]
    assert _actions(run)[-1] == (3, "complete", "incomplete", [])
    assert 4 not in run.model.payloads
    assert (_outcome(run), settled) == (("completed", "planner_completed"), ["incomplete"])


def test_a_sweep_round_with_nothing_acceptable_ends_the_sweep_not_the_run():
    rounds = {
        1: [_intent("a1", target=X)],
        2: _complete("achieved"),
        3: [_intent("n3", target=TARGET + "/n")],
        4: _complete("achieved"),
    }
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),))})
    run = _engine_run(
        rounds, worker, max_rounds=8, max_final_review_sweep_rounds=2, **NO_FLOOR)
    assert worker.started == ["a1"]
    assert _sweep_events(run) == [
        (STARTED, 2, {"rounds": 2, "intent_ids": ["a1"]}),
        (FINISHED, 3, {"outcome": "refused_only", "rounds_used": 1}),
    ]
    # The second allowed sweep round is not used: round 4 is an ordinary round.
    assert _marker(run, 4) is None
    assert _actions(run)[-1] == (4, "complete", "achieved", [])
    assert _outcome(run) == ("completed", "planner_completed")


def test_a_planner_written_before_the_keyword_gets_the_sweep_without_the_marker(monkeypatch):
    original = Planner.decide

    def decide(self, spec, state=None, *, remaining_intents=None, remaining_steps=None,
               remaining_tool_calls=None, executor=None, event_sink=None, run_id="",
               intent_context=None, lineage_handoff=None):
        return original(
            self, spec, state, remaining_intents=remaining_intents,
            remaining_steps=remaining_steps, remaining_tool_calls=remaining_tool_calls,
            executor=executor, event_sink=event_sink, run_id=run_id,
            intent_context=intent_context, lineage_handoff=lineage_handoff)

    monkeypatch.setattr(Planner, "decide", decide)
    rounds = {
        1: [_intent("a1", target=X)],
        2: _complete("achieved"),
        3: [_intent("n3", target=TARGET + "/n"), _retry("a3", "a1")],
        4: _complete("achieved"),
    }
    worker = ScriptWorker({"a1": Outcome(findings=(_ask(),)),
                           "a3": Outcome(findings=(_decided(),))})
    run = _engine_run(rounds, worker, max_rounds=8, **NO_FLOOR)
    # The engine rule holds without the planner's help; only the marker is missing.
    assert worker.started == ["a1", "a3"]
    assert [event.intent_id for event in run.events_of(SKIPPED)] == ["n3"]
    assert _marker(run, 3) is None
    assert [name for name, _, _ in _sweep_events(run)] == [STARTED, FINISHED]
