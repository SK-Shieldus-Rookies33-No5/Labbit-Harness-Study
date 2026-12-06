"""Live frontier slice and the opt-in frontier coverage gate of the iterative planner.

Contract: with `frontier_coverage_gate` absent, prompts and decisions are unchanged. With it
enabled, a planner COMPLETE is rejected once per round while unvisited or unassessed templates
remain, budgets remain and the frontier has not stalled for `max_stagnant_rounds` rounds; ABORT
always passes; every gated terminal decision records the remaining frontier counts.
"""

import json
from dataclasses import replace

import pytest
from test_engine import _decision_json, _intent_dict, _text
from test_time_budgets import FakeWorker

from base_harness.engine import ExplorationEngine
from base_harness.model import ScriptedClient
from base_harness.planner import FrontierCoverageGate, Planner
from base_harness.planner.frontier import build_frontier, gate_verdict, stagnant_rounds
from base_harness.run_plan import ExperimentError, effective_config, load_experiment
from base_harness.tools import ToolRegistry
from base_harness.types import (
    BolaApiCandidate,
    ExplorationState,
    Finding,
    IntentExecutionSummary,
    LoginResult,
    ObjectiveSpec,
    PlannerAction,
    ScopeSpec,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    XssCandidateAssessment,
    XssInputCandidate,
)

BASE = "https://bank.test"
SCOPE = ScopeSpec(allowed_hosts=("bank.test",), target_urls=(BASE + "/",))
GATE = FrontierCoverageGate(enabled=True, max_stagnant_rounds=2, top_k=20)


def _activity(call_id, tool, url, status=ToolStatus.OK):
    return ToolActivitySummary(call_id, tool, status, url)


def _summary(intent_id, round_index, *activities, **fields):
    return IntentExecutionSummary(
        intent_id=intent_id,
        worker_run_id="w-" + intent_id,
        round_index=round_index,
        intent=intent_id,
        target="",
        stop_reason=StopReason.COMPLETED,
        final_text="",
        steps=1,
        tool_calls=len(activities),
        tool_activities=activities,
        **fields,
    )


def _state(*summaries, round_index=None, **fields):
    rounds = round_index if round_index is not None else max(
        (s.round_index for s in summaries), default=0
    )
    return ExplorationState("run", round_index=rounds, summaries=summaries, **fields)


def _key(node):
    return node.context, node.method, node.template, node.state


def test_frontier_accumulates_dedupes_templates_and_partitions_contexts():
    candidate = XssInputCandidate("c1", "POST", BASE + "/transfer", "body", "memo", False)
    anonymous = _summary(
        "a", 1,
        _activity("1", "http_request", BASE + "/api/items/1?page=2&token=SECRET"),
        _activity("2", "http_request", BASE + "/api/items/2"),
        _activity("3", "http_request", BASE + "/admin", ToolStatus.BLOCKED),
        _activity("4", "http_request", "https://evil.test/api/x"),
        _activity("5", "http_request", BASE + "/static/app.js"),
        _activity("6", "http_request", BASE + "/v/eyJhbGciOiJIUzI1NiJ9.e30.sig"),
        _activity("7", "sqlmap_sqli_scan", BASE + "/api/search?q=1"),
        _activity("8", "http_request", BASE + "/api/search?q=1"),
        _activity("9", "http_request", BASE + "/#/settings/profile"),
        discovered_input_candidates=(candidate,),
        discovered_bola_candidates=(
            BolaApiCandidate(
                "b1", "GET", BASE + "/api/accounts/7f3c2a10-0000-4000-8000-000000000001",
                "javascript", "a", "w-a", "1", "t1",
            ),
        ),
    )
    authenticated = _summary(
        "b", 2,
        _activity("1", "http_request", BASE + "/api/items/3"),
        login_results=(LoginResult("acct", True),),
        findings=(Finding("xss", Verdict.REVIEW, "t", BASE + "/api/items/9", "r"),),
    )
    state = _state(
        anonymous, authenticated,
        candidate_assessments=(XssCandidateAssessment("c1", "a", "w-a", Verdict.PASS, "ok"),),
        input_candidates=(replace(candidate, source_intent_id="a"),),
    )
    frontier = build_frontier(state, SCOPE)
    assert sorted(map(_key, frontier.nodes)) == sorted([
        ("anonymous", "GET", "/", "discovered"),
        ("anonymous", "GET", "/api/items/{id}", "visited"),
        ("anonymous", "GET", "/admin", "blocked"),
        ("anonymous", "GET", "/api/search", "assessed"),
        ("anonymous", "GET", "/#/settings/profile", "visited"),
        ("anonymous", "POST", "/transfer", "assessed"),
        ("anonymous", "GET", "/api/accounts/{id}", "discovered"),
        ("authenticated", "GET", "/api/items/{id}", "assessed"),
    ])
    assert frontier.counts() == {"discovered": 2, "visited": 2, "assessed": 3, "blocked": 1}
    assert (frontier.unvisited, frontier.unassessed) == (2, 2)
    items = {n.template: n for n in frontier.nodes if n.context == "anonymous"}
    assert items["/api/items/{id}"].parameters == ("page",)  # sensitive name and values dropped
    text = json.dumps(frontier.summary(20))
    for leaked in ("SECRET", "token", "evil.test", "eyJ", "app.js", "/1", "/2"):
        assert leaked not in text, leaked
    # Replaying the same state gives the same frontier.
    assert build_frontier(state, SCOPE) == frontier


def test_compact_projection_is_prioritized_bounded_and_never_the_raw_graph():
    activities = [
        _activity(str(i), "http_request", f"{BASE}/page-{chr(97 + i)}") for i in range(20)
    ]
    summary = _summary(
        "a", 1, *activities,
        discovered_bola_candidates=tuple(
            BolaApiCandidate(f"b{i}", "GET", f"{BASE}/api/thing-{chr(97 + i)}", "javascript",
                             "a", "w-a", "1", "t") for i in range(10)
        ),
        discoveries=(),
    )
    frontier = build_frontier(_state(summary), SCOPE)
    projection = frontier.summary(5, stagnant_rounds=0)
    assert set(projection) == {
        "scope", "counts", "unvisited", "unassessed", "top_remaining",
        "top_remaining_omitted_count", "stagnant_rounds",
    }
    assert projection["counts"] == {"discovered": 11, "visited": 20, "assessed": 0, "blocked": 0}
    assert len(projection["top_remaining"]) == 5
    assert projection["top_remaining_omitted_count"] == 31 - 5
    # Unassessed visits first, in first-seen order; then unvisited APIs before pages.
    assert [i["template"] for i in projection["top_remaining"]] == [
        "/page-a", "/page-b", "/page-c", "/page-d", "/page-e",
    ]
    tail = frontier.top(31)[20:]
    assert [n.template for n in tail][:10] == [f"/api/thing-{chr(97 + i)}" for i in range(10)]
    assert tail[-1].template == "/"
    assert len(json.dumps(projection)) < 2000


def test_stagnant_rounds_count_trailing_rounds_without_frontier_change():
    first = _summary("a", 1, _activity("1", "http_request", BASE + "/a"))
    same = _summary("b", 2, _activity("1", "http_request", BASE + "/a"))
    assert stagnant_rounds(_state(first), SCOPE) == 0
    assert stagnant_rounds(_state(first, same), SCOPE) == 1
    assert stagnant_rounds(_state(first, same, round_index=3), SCOPE) == 2
    moved = _summary("c", 4, _activity("1", "http_request", BASE + "/b"))
    assert stagnant_rounds(_state(first, same, moved), SCOPE) == 0


@pytest.mark.parametrize(
    "remaining, stagnant, budget, reject, reason",
    [
        (True, 0, True, True, "frontier_remaining"),
        (False, 0, True, False, "frontier_exhausted"),
        (True, 2, True, False, "saturated"),
        (True, 0, False, False, "budget_exhausted"),
    ],
)
def test_gate_verdict(remaining, stagnant, budget, reject, reason):
    summary = _summary("a", 1, _activity("1", "http_request", BASE + "/a"))
    if not remaining:
        summary = _summary("a", 1, _activity("1", "sqlmap_sqli_scan", BASE + "/"))
    frontier = build_frontier(_state(summary), SCOPE)
    verdict = gate_verdict(GATE, frontier, stagnant, budget_left=budget)
    assert (verdict.reject, verdict.reason) == (reject, reason)


# --------------------------------------------------------------------------- planner


SPEC = ObjectiveSpec("Map the bank", scope=SCOPE)
COMPLETE = _decision_json("complete", "done")
ABORT = _decision_json("abort", "target unreachable: 503", stop_reason="stop")


def _continue(intent_id="next"):
    item = _intent_dict(intent_id, max_steps=1)
    return _decision_json("continue", "go", [item])


def _payload(model, call=0):
    return json.loads(model.calls[call][0][1].content)


def _decide(model, state, gate=GATE, **kwargs):
    planner = Planner(model, ToolRegistry(), frontier_gate=gate)
    return planner, planner.decide(SPEC, state, **kwargs)


REMAINING = _state(_summary("a", 1, _activity("1", "http_request", BASE + "/api/items/1")))


def test_gate_rejects_premature_complete_and_reprompts_with_top_k():
    model = ScriptedClient([COMPLETE, _continue()])
    planner, decision = _decide(model, REMAINING)
    assert decision.action is PlannerAction.CONTINUE
    assert planner.frontier_gate_overrides == 1
    assert len(model.calls) == 2
    assert _payload(model)["frontier_summary"]["unvisited"] == 1
    assert _payload(model)["frontier_summary"]["unassessed"] == 1
    reprompt = model.calls[1][0][-1].content
    assert "frontier coverage gate rejected" in reprompt
    assert "GET /api/items/{id} (unassessed api_endpoint" in reprompt
    assert "GET / (unvisited page_route" in reprompt


def test_gate_allows_complete_when_frontier_is_empty():
    done = _state(_summary("a", 1, _activity("1", "sqlmap_sqli_scan", BASE + "/")))
    model = ScriptedClient([COMPLETE])
    planner, decision = _decide(model, done)
    assert decision.action is PlannerAction.COMPLETE and len(model.calls) == 1
    assert planner.frontier_gate_overrides == 0
    assert "stop_reason=frontier_exhausted; remaining unvisited=0 unassessed=0" in (
        decision.summary
    )


def test_gate_allows_complete_after_saturation():
    first = _summary("a", 1, _activity("1", "http_request", BASE + "/a"))
    stalled = _state(first, round_index=3)
    model = ScriptedClient([COMPLETE])
    _, decision = _decide(model, stalled)
    assert decision.action is PlannerAction.COMPLETE and len(model.calls) == 1
    assert "stop_reason=saturated; remaining unvisited=1 unassessed=1" in decision.summary
    assert "stagnant_rounds=2" in decision.summary


def test_gate_allows_complete_when_budget_is_exhausted():
    model = ScriptedClient([COMPLETE])
    _, decision = _decide(model, REMAINING, remaining_intents=0)
    assert decision.action is PlannerAction.COMPLETE and len(model.calls) == 1
    assert "stop_reason=budget_exhausted" in decision.summary


def test_gate_never_blocks_abort():
    model = ScriptedClient([ABORT])
    planner, decision = _decide(model, REMAINING)
    assert decision.action is PlannerAction.ABORT and len(model.calls) == 1
    assert decision.summary == "target unreachable: 503"
    assert planner.frontier_gate_overrides == 0


def test_gate_reprompts_once_per_round_and_records_a_declined_override():
    model = ScriptedClient([COMPLETE, COMPLETE])
    planner, decision = _decide(model, REMAINING)
    assert decision.action is PlannerAction.COMPLETE and len(model.calls) == 2
    assert planner.frontier_gate_overrides == 1
    assert (
        "frontier_coverage_gate: stop_reason=planner_retry_exhausted; remaining unvisited=1 "
        "unassessed=1 blocked=0; stagnant_rounds=0; overrides=1"
    ) in decision.summary


@pytest.mark.parametrize("gate", [None, FrontierCoverageGate(enabled=False)])
def test_disabled_gate_keeps_prompt_and_decision_identical(gate):
    baseline = ScriptedClient([COMPLETE])
    Planner(baseline, ToolRegistry()).decide(SPEC, REMAINING)
    model = ScriptedClient([COMPLETE])
    _, decision = _decide(model, REMAINING, gate=gate)
    assert decision.action is PlannerAction.COMPLETE and decision.summary == "done"
    assert [m.content for m in model.calls[0][0]] == [m.content for m in baseline.calls[0][0]]
    assert "frontier_summary" not in _payload(model)


def test_engine_run_stops_cleanly_at_saturation_with_remaining_counts():
    final = _text('{"summary":"done","objective_outcome":"incomplete"}')
    model = ScriptedClient([
        COMPLETE, _continue("r1"),  # round 1: rejected, continues
        COMPLETE, _continue("r2"),  # round 2: no frontier change yet (stagnant 1), rejected
        COMPLETE,  # round 3: stagnant 2 -> saturated, accepted
        final,
    ])
    worker = FakeWorker()
    planner = Planner(model, ToolRegistry(), frontier_gate=GATE)
    result = ExplorationEngine(planner, worker).run(SPEC)
    assert worker.executed == ["r1", "r2"]
    assert planner.frontier_gate_overrides == 2
    terminal = result.state.decisions[-1]
    assert terminal.action is PlannerAction.COMPLETE
    assert "stop_reason=saturated; remaining unvisited=1 unassessed=0" in terminal.summary


# --------------------------------------------------------------------------- configuration


def _config(tmp_path, **fields):
    data = {
        "schema_version": "experiment-1",
        "name": "frontier",
        "objective": "Map the target",
        "target": {"base_url": "https://example.test/", "allowed_hosts": ["example.test"]},
        **fields,
    }
    path = tmp_path / "experiment.json"
    path.write_text(json.dumps(data))
    return load_experiment(path)


@pytest.mark.parametrize(
    "fields, expected",
    [
        ({}, None),
        ({"frontier_coverage_gate": {"enabled": False}}, None),
        ({"frontier_coverage_gate": {"enabled": False, "top_k": 5}}, None),
        ({"frontier_coverage_gate": {"enabled": True}}, FrontierCoverageGate(True, 2, 20)),
        (
            {"frontier_coverage_gate": {"enabled": True, "max_stagnant_rounds": 4, "top_k": 7}},
            FrontierCoverageGate(True, 4, 7),
        ),
    ],
)
def test_config(tmp_path, fields, expected):
    cfg = _config(tmp_path, **fields)
    assert cfg.frontier_coverage_gate == expected
    effective = effective_config(cfg)
    if expected is None:
        assert "frontier_coverage_gate" not in effective
    else:
        assert effective["frontier_coverage_gate"] == {
            "enabled": True,
            "max_stagnant_rounds": expected.max_stagnant_rounds,
            "top_k": expected.top_k,
        }


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        [],
        {},
        {"enabled": 1},
        {"enabled": "true"},
        {"enabled": True, "extra": 1},
        {"enabled": True, "max_stagnant_rounds": 0},
        {"enabled": True, "max_stagnant_rounds": 21},
        {"enabled": True, "max_stagnant_rounds": "2"},
        {"enabled": True, "max_stagnant_rounds": True},
        {"enabled": True, "max_stagnant_rounds": 2.0},
        {"enabled": True, "top_k": 0},
        {"enabled": True, "top_k": 51},
        {"enabled": False, "top_k": -1},
    ],
)
def test_bad_config(tmp_path, value):
    with pytest.raises(ExperimentError, match="frontier_coverage_gate"):
        _config(tmp_path, frontier_coverage_gate=value)


def test_gate_type_rejects_out_of_range_values():
    for kwargs in ({"top_k": 0}, {"max_stagnant_rounds": 21}, {"enabled": 1}, {"top_k": True}):
        with pytest.raises(ValueError):
            FrontierCoverageGate(**kwargs)
