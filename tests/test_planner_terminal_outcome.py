"""Terminal planner decisions must state proposed_outcome (user decision 2, 2026-12-03).

Contract owner: planner decision validation (`planner/iterative.py` validate_decision_payload).
A complete/abort without proposed_outcome is rejected as a decision validation error, so the
existing decision retry path asks the model to fix it; when retries run out the round fails
as planner_error and the run never settles as achieved. continue is unaffected (it still may
not carry the field). Stored decisions and reports are not re-validated, so records written
before the field became required (proposed_outcome None) still render as "미기재".
Offline only: ScriptedClient planner, fake worker, real SQLite settlement store.
"""

import json
from dataclasses import replace

import pytest
from test_engine import _intent_dict as _engine_intent_dict
from test_engine import _text
from test_objective_settlement import CRITERIA, send, summary
from test_planner_conditional_guidance import _BASE_SYSTEM, NEUTRAL, _messages, _state
from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

from base_harness.engine import ExplorationEngine
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.settlement import SettlementStore
from base_harness.tools import ToolRegistry
from base_harness.types import (
    EngineStopReason,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunLifecycleStatus,
)

MISSING = "a complete or abort decision requires proposed_outcome"


def _intent_dict(intent_id, **kwargs):
    """Engine intent fixture without harness-owned tools; profile selects the tools."""
    kwargs.pop("tools", None)
    item = _engine_intent_dict(intent_id, **kwargs)
    item.pop("tools", None)
    item.setdefault("profile_id", "general")
    return item


def _payload(action, outcome=None, intents=()):
    data = {"action": action, "summary": f"{action} decision", "intents": list(intents)}
    if outcome is not None:
        data["proposed_outcome"] = outcome
    return json.dumps(data)


def _parse(content):
    return Planner(ScriptedClient([]), ToolRegistry()).parse_decision(
        ObjectiveSpec("offline"), content
    )


@pytest.mark.parametrize("action", ["complete", "abort"])
def test_terminal_decision_without_outcome_is_rejected_with_fixable_message(action):
    with pytest.raises(PlannerError) as caught:
        _parse(_payload(action))
    message = str(caught.value)
    assert MISSING in message
    assert '"achieved"' in message and '"incomplete"' in message


@pytest.mark.parametrize("action", ["complete", "abort"])
@pytest.mark.parametrize("outcome", ["achieved", "incomplete"])
def test_terminal_decision_with_outcome_is_accepted(action, outcome):
    decision = _parse(_payload(action, outcome))
    assert (decision.action.value, decision.proposed_outcome) == (action, outcome)


def test_continue_is_unaffected_and_still_may_not_propose_an_outcome():
    intent = _intent_dict("look", tools=[])
    accepted = _parse(_payload("continue", intents=[intent]))
    assert accepted.action is PlannerAction.CONTINUE and accepted.proposed_outcome is None
    with pytest.raises(PlannerError, match="only a terminal decision proposes an outcome"):
        _parse(_payload("continue", "achieved", intents=[intent]))
    with pytest.raises(PlannerError) as caught:
        _parse(_payload("continue", "achieved", intents=[intent]))
    assert MISSING not in str(caught.value)


def test_system_prompt_states_the_terminal_requirement_and_stays_fixed():
    system = _messages(ObjectiveSpec(NEUTRAL), _state())[0].content
    assert "On `complete` or `abort`, `proposed_outcome` is required" in system
    schema = json.loads(system.split("Schema: ", 1)[1].split("\nWorker tool catalog", 1)[0])
    rule = schema["allOf"][0]
    assert rule["if"]["properties"]["action"]["enum"] == ["complete", "abort"]
    assert rule["then"] == {"required": ["proposed_outcome"]}
    assert schema["properties"]["proposed_outcome"] == {"enum": ["achieved", "incomplete"]}
    assert system == _BASE_SYSTEM  # messages[0] is still one fixed string for the run


def test_missing_outcome_is_corrected_by_the_decision_retry():
    model = ScriptedClient([_text(_payload("complete")), _text(_payload("complete", "incomplete"))])
    decision = Planner(model, ToolRegistry()).decide(ObjectiveSpec("offline"))
    assert (decision.action, decision.proposed_outcome) == (PlannerAction.COMPLETE, "incomplete")
    assert len(model.calls) == 2
    retry_prompt = model.calls[1][0][-1].content
    assert retry_prompt.startswith("The previous planner decision was rejected")
    assert MISSING in retry_prompt


def _engine_run(tmp_path, terminal_responses):
    store = SettlementStore(tmp_path / "db")

    def produce(_intent):
        send(store, "table")
        send(store, "summary", summary())

    model = ScriptedClient([
        _text(_payload("continue", intents=[_intent_dict("write", tools=[])])),
        *(_text(content) for content in terminal_responses),
    ])
    result = ExplorationEngine(Planner(model, ToolRegistry()), FakeWorker(produce)).run(
        ObjectiveSpec("offline", criteria=CRITERIA), run_id="job", settlement_store=store,
    )
    return result, store, model


def test_exhausted_retries_without_outcome_fail_the_run_and_never_settle_achieved(tmp_path):
    result, store, model = _engine_run(tmp_path, [_payload("complete")] * 3)
    assert len(model.calls) == 4  # one continue round, then the three decision attempts
    assert result.status is RunLifecycleStatus.FAILED
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert MISSING in result.error
    settled = store.read("job")
    # The evidence alone is complete; the missing terminal claim must not turn it into success.
    assert settled["assessment"] == "complete"
    assert settled["objective_outcome"] == "failed"
    assert result.objective_outcome.value != "achieved"
    assert result.exit_code != 0


@pytest.mark.parametrize(
    "outcome,expected,reason",
    [("achieved", "achieved", "verified"),
     ("incomplete", "incomplete", "planner_reported_incomplete")],
)
def test_retried_terminal_outcome_reaches_settlement(tmp_path, outcome, expected, reason):
    result, store, model = _engine_run(
        tmp_path, [_payload("complete"), _payload("complete", outcome)]
    )
    assert len(model.calls) == 3
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    settled = store.read("job")
    assert (settled["objective_outcome"], settled["reason"]) == (expected, reason)


def test_legacy_terminal_record_without_outcome_still_reports_unrecorded(tmp_path):
    """Planners outside model validation (and records from before the rule) keep None."""
    from base_harness.report.exporter import render_report_json, render_report_markdown

    store = SettlementStore(tmp_path / "db")

    def produce(_intent):
        send(store, "table")
        send(store, "summary", summary())

    legacy = PlannerDecision(2, PlannerAction.COMPLETE, "done")  # no proposed_outcome
    result = ExplorationEngine(FakePlanner([_continue(_task("write")), legacy]),
                               FakeWorker(produce)).run(
        ObjectiveSpec("offline", criteria=CRITERIA), run_id="job", settlement_store=store,
    )
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert json.loads(render_report_json(result))["planner_terminal"]["proposed_outcome"] is None
    assert "계획기 판단 `미기재`" in render_report_markdown(result)
    # Settlement keeps treating None as "no claim": it cannot lower a complete assessment.
    assert store.read("job")["objective_outcome"] == "achieved"


# ------------------------- engine-made terminal states (83a4985 uncommitted-change review NB-1/2)


def test_bola_replan_records_converted_complete_as_continue_without_outcome():
    """NB-2: a COMPLETE the engine turns into a BOLA replan is recorded as a continue, and a
    continue proposes no outcome (validate_decision_payload; planning.py keeps the same rule)."""
    from test_planner_defects import BOLA_RUN, _complete, _FakePlanner, _FakeWorker, _run
    from test_planner_defects import _continue as _round
    from test_planner_defects import _task as _defect_task

    from base_harness.types import BolaApiCandidate, RunConstraints

    lead = BolaApiCandidate(
        "bola_post_0", "POST", "https://bank.example/api/profiles/0",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            if intent.id == "discover":
                return replace(artifact, summary=replace(
                    artifact.summary, discovered_bola_candidates=(lead,),
                ))
            return artifact

    achieved = replace(_complete(), summary="early complete", proposed_outcome="achieved")
    planner = _FakePlanner([
        _round(1, _defect_task("discover")),
        achieved,
        _round(3, replace(_defect_task("investigate"), bola_candidate_id=lead.candidate_id)),
        replace(_complete(), proposed_outcome="achieved"),
    ])
    result, _ = _run(planner, Worker(), RunConstraints(max_rounds=6), objective="Check BOLA",
                     **BOLA_RUN)
    converted = [d for d in result.state.decisions if d.summary == "early complete"]
    assert [(d.action, d.proposed_outcome) for d in converted] == [(PlannerAction.CONTINUE, None)]
    assert all(
        d.proposed_outcome is None
        for d in result.state.decisions if d.action is PlannerAction.CONTINUE
    )


def test_blocked_bola_route_mismatch_termination_settles_with_incomplete_planner_outcome(
    tmp_path,
):
    """NB-1: two decisions whose only intents target a route-mismatched BOLA candidate end the
    run as planner_completed; the engine ended it because work is left, so the planner outcome
    passed to settlement is incomplete (it was None)."""
    from dataclasses import replace as _replace

    from test_objective_settlement import CRITERIA as _CRITERIA

    from base_harness.types import (
        BolaApiCandidate,
        BolaPostVerification,
        FinishReason,
        Message,
        ModelResponse,
        RunConstraints,
        ToolActivitySummary,
        ToolSpec,
        ToolStatus,
    )

    cid = "bola_0123456789abcdef"
    candidate = BolaApiCandidate(
        cid, "POST", "http://127.0.0.1:8080/api/items/{object}", "http", "seed", "w0", "c0",
        "tx0", "a" * 64,
    )
    calls = 0

    class Worker(FakeWorker):
        def execute_intent(self, intent, **kwargs):
            nonlocal calls
            calls += 1
            artifact = super().execute_intent(intent, **kwargs)
            if intent.id == "seed":
                return _replace(artifact, summary=_replace(
                    artifact.summary, discovered_bola_candidates=(candidate,),
                ))
            verification = BolaPostVerification(
                call_id=f"vc-{calls}", case_id=cid, source_transaction_id="tx0",
                cross_transaction_id=f"cx-{calls}", transaction_ids=(f"cx-{calls}",),
            )
            activity = ToolActivitySummary(
                call_id=f"vc-{calls}", tool_name="bola_verify_observed_post",
                status=ToolStatus.OK, preview="{}",
            )
            return _replace(artifact, summary=_replace(
                artifact.summary, bola_post_verifications=(verification,),
                tool_activities=(activity,), tool_calls=1, progressed=True,
            ))

    registry = ToolRegistry()
    for name in ("http_request", "auth_context_handoff", "bola_verify_observed_post"):
        registry.register(ToolSpec(
            name=name, description=name, parameters={"type": "object", "properties": {}},
            handler=lambda args: None,
        ))

    def round_(intent_id, candidate_id=None):
        intent = {
            "id": intent_id, "intent": intent_id, "task": intent_id, "instructions": "do work",
            "profile_id": "bola_idor" if candidate_id else "general",
            "max_steps": 8, "max_tool_calls": 16,
        }
        if candidate_id:
            intent["bola_candidate_id"] = candidate_id
        body = {"action": "continue", "summary": intent_id, "intents": [intent]}
        return ModelResponse(Message("assistant", json.dumps(body)), FinishReason.STOP)

    model = ScriptedClient([
        round_("seed"), round_("try1", cid), round_("try2", cid),
        round_("blocked1", cid), round_("blocked2", cid),
    ])

    class Recording(SettlementStore):
        planner_outcomes = []

        def settle(self, *args, **kwargs):
            self.planner_outcomes.append(kwargs.get("planner_outcome"))
            return super().settle(*args, **kwargs)

    store = Recording(tmp_path / "run.sqlite3")
    result = ExplorationEngine(Planner(model, registry), Worker()).run(
        ObjectiveSpec(
            "Check BOLA on {base_url}",
            constraints=RunConstraints(max_rounds=7, max_no_progress_rounds=10),
            criteria=_CRITERIA,
        ),
        run_id="bola-mm", settlement_store=store,
    )
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED,
    )
    assert result.state.decisions[-1].action is PlannerAction.CONTINUE
    assert [w.reason for w in result.state.incomplete_work].count(
        "bola_candidate_route_mismatch"
    ) == 2
    assert Recording.planner_outcomes == ["incomplete"]
    assert store.read("bola-mm")["objective_outcome"] == "incomplete"
