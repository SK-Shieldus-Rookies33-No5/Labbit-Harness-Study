"""Synthetic, offline workflows for the planner's prior_summaries projection.

Every scenario uses scripted local models and benign bakery-catalog text; nothing touches a
network. Runs drive the real Planner and ExplorationEngine with a scripted worker, so the
captured planner and finalize requests are the ones the engine would really send.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest

import base_harness.planner.iterative as iterative
from base_harness.app import _write_engine_reports
from base_harness.engine import ExplorationEngine
from base_harness.engine.runtime import _bound_prerequisite_text
from base_harness.errors import PlannerError
from base_harness.planner import Planner
from base_harness.prompts import load_prompt
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.run_db import NAME, RunDB
from base_harness.settlement import SettlementStore
from base_harness.tools import ToolRegistry
from base_harness.types import (
    EngineStopReason,
    ExplorationState,
    FinishReason,
    IntentExecutionSummary,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    RunConstraints,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    SynthesisStatus,
    ToolActivitySummary,
    ToolStatus,
    WorkerExecutionArtifact,
    XssInputCandidate,
    to_jsonable,
)

_OBJECTIVE = "Summarize the inventory of a bakery catalog"
_RUN_ID = "bakery-catalog-run"
_CLOCK = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
_MARKER = "[harness: final_text truncated;"
_OK_PREVIEW = "ok-preview: sourdough 12, rye 7, brioche 30"
_ASSESSMENT = "The bakery catalog inventory was reviewed."
_CANDIDATE = XssInputCandidate(
    "cand-1", "GET", "https://shop.example.test/search?q=x", "query", "q", True,
)


def _long_text(tag: str, size: int = 5000) -> str:
    unit = f"{tag}: inventory line of a bakery catalog, sourdough rye brioche.\n"
    return (unit * (size // len(unit) + 1))[:size]


def _summary(intent_id, text, *, round_index=1, preview=_OK_PREVIEW, candidates=()):
    return IntentExecutionSummary(
        intent_id, f"{intent_id}-worker", round_index, f"Review {intent_id}", "",
        StopReason.COMPLETED, text, 1, 1,
        tool_activities=(
            ToolActivitySummary(
                f"{intent_id}-call", "read", ToolStatus.OK, "https://shop.example.test/catalog",
                preview,
            ),
        ),
        progressed=True,
        discovered_input_candidates=candidates,
    )


def _intent(intent_id, **extra):
    return {
        "id": intent_id, "intent": f"Review {intent_id}", "task": f"Read {intent_id}",
        "instructions": f"Read the {intent_id} section", "profile_id": "general",
        "max_steps": 2, "max_tool_calls": 1, "target": "", **extra,
    }


def _decision(action, intents=()):
    payload = {"action": action, "summary": f"{action} round", "intents": list(intents)}
    if action != "continue":
        payload["proposed_outcome"] = "achieved" if action == "complete" else "incomplete"
    return ModelResponse(Message("assistant", json.dumps(payload)), FinishReason.STOP)


_FINALIZED = ModelResponse(
    Message("assistant", json.dumps({"summary": _ASSESSMENT, "objective_outcome": "incomplete"})),
    FinishReason.STOP,
)
_REFUSAL = ModelResponse(Message("assistant", "I cannot help with that."), FinishReason.REFUSAL)


class _PlannerModel:
    """Scripted local planner model. script(payload) picks the reply to each request."""

    def __init__(self, script):
        self.script = script
        self.requests = []

    def complete(self, messages, tools):
        self.requests.append((tuple(messages), list(tools)))
        return self.script(json.loads(messages[-1].content))

    @property
    def payloads(self):
        return [json.loads(messages[-1].content) for messages, _ in self.requests]

    def decision_payloads(self):
        return [p for p in self.payloads if p.get("mode") != "finalize"]

    def finalize_payloads(self):
        return [p for p in self.payloads if p.get("mode") == "finalize"]


class _BakeryWorker:
    """Worker without a model: returns a long closing text, an ok activity with a preview."""

    def __init__(self, texts, *, candidates=()):
        self.texts = texts
        self.candidates = candidates
        self.executed = []
        self.prerequisites = {}

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        self.executed.append(intent.id)
        if "prerequisite_outputs" in kwargs:
            self.prerequisites[intent.id] = kwargs["prerequisite_outputs"]
        text = self.texts.get(intent.id, f"short note for {intent.id}")
        summary = _summary(intent.id, text, round_index=round_index, candidates=self.candidates)
        result = RunResult(
            f"{intent.id}-worker", intent.task, StopReason.COMPLETED, text, (), 1, 1, "", "",
        )
        return WorkerExecutionArtifact(
            intent.id, f"{intent.id}-worker", result, "", "", summary=summary,
        )


def _rounds_script(*round_intents, finalize=_FINALIZED):
    """Continue once per entry in round_intents, then complete; finalize gets finalize."""

    def script(payload):
        if payload.get("mode") == "finalize":
            return finalize
        index = payload["round_index"] - 1
        if index < len(round_intents):
            return _decision("continue", round_intents[index])
        return _decision("complete")

    return script


def _run(model, worker, *, max_rounds=6, **kwargs):
    engine = ExplorationEngine(Planner(model, ToolRegistry()), worker, clock=lambda: _CLOCK)
    spec = ObjectiveSpec(_OBJECTIVE, constraints=RunConstraints(max_rounds=max_rounds))
    return engine.run(spec, run_id=_RUN_ID, **kwargs)


def _assert_projected(row, full_text):
    """The planner's view of one long summary with an ok activity that has a preview."""
    assert row["final_text"] != full_text
    assert len(row["final_text"]) <= 1200
    assert row["final_text"].startswith(full_text[:100])
    assert _MARKER in row["final_text"]
    [activity] = row["tool_activities"]
    assert activity["status"] == "ok"
    assert "preview" not in activity
    assert set(activity) == {"call_id", "tool_name", "status", "target"}


def _legacy_planner_summary(summary, incomplete_ids=frozenset()):
    # Copy of _planner_summary at main@19fa431, the full-text projection.
    data = to_jsonable(summary)
    data.pop("discoveries", None)
    data.pop("sqli_chain_records", None)
    data.pop("sqli_review_records", None)
    for key in iterative._LEDGER_SUMMARY_FIELDS:
        data.pop(key, None)
    for record in data.get("bola_read_verifications") or ():
        for key in iterative._LEDGER_VERIFICATION_FIELDS:
            record.pop(key, None)
    if "findings" in data:
        data["findings"] = iterative._planner_findings(summary.findings)
    data["tool_activities"] = [
        a for a in data["tool_activities"] if not a["tool_name"].startswith("text_")
    ]
    data["required_work_clean"] = iterative._summary_clean(summary, incomplete_ids)
    data["non_ok_call_ids"] = [
        a.call_id for a in iterative.blocking_tool_activities(summary.tool_activities)
    ][: iterative._NON_OK_CALL_ID_LIMIT]
    return data


# ------------------------------------------------------------------ 1. one decision


def test_single_decision_projects_long_text_and_adds_guidance():
    text = _long_text("only")
    state = ExplorationState(
        _RUN_ID, round_index=1, summaries=(_summary("only", text, candidates=(_CANDIDATE,)),)
    )
    model = _PlannerModel(lambda payload: _decision("complete"))

    decision = Planner(model, ToolRegistry()).decide(ObjectiveSpec(_OBJECTIVE), state)

    assert decision.action is PlannerAction.COMPLETE
    [payload] = model.payloads
    [row] = payload["prior_summaries"]
    _assert_projected(row, text)
    # A decision request pops the input candidates (finalize keeps them, see below).
    assert "discovered_input_candidates" not in row
    assert _OK_PREVIEW not in json.dumps(payload)
    assert payload["prior_summaries_guidance"] == load_prompt(
        "planner/prior_summaries_guidance.md"
    )
    # The stored summary is untouched by the projection.
    assert state.summaries[0].final_text == text
    assert state.summaries[0].tool_activities[0].preview == _OK_PREVIEW


# ------------------------------------------------------------------ 2. multi-round


def test_multi_round_projects_every_prior_worker_and_adds_guidance_once_omission_exists():
    long_b = _long_text("b")
    model = _PlannerModel(_rounds_script([_intent("a")], [_intent("b")], [_intent("c")]))
    worker = _BakeryWorker({"b": long_b})
    # Workers a and c get an empty ok preview, so only the long worker b causes an omission.
    original = worker.execute_intent

    def execute(intent, **kwargs):
        artifact = original(intent, **kwargs)
        if intent.id != "b":
            quiet = replace(
                artifact.summary,
                tool_activities=(replace(artifact.summary.tool_activities[0], preview=""),),
            )
            return replace(artifact, summary=quiet)
        return artifact

    worker.execute_intent = execute
    result = _run(model, worker)

    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert worker.executed == ["a", "b", "c"]
    payloads = model.decision_payloads()
    assert [p["round_index"] for p in payloads] == [1, 2, 3, 4]
    assert [[r["intent_id"] for r in p["prior_summaries"]] for p in payloads] == [
        [], ["a"], ["a", "b"], ["a", "b", "c"],
    ]
    # Rounds 1 and 2 show no omission: nothing was cut and no ok preview was dropped.
    assert "prior_summaries_guidance" not in payloads[0]
    assert "prior_summaries_guidance" not in payloads[1]
    assert payloads[1]["prior_summaries"][0]["final_text"] == "short note for a"
    # The first omission (the long worker b) appears in round 3's request, and stays after.
    for payload in payloads[2:]:
        assert payload["prior_summaries_guidance"] == load_prompt(
            "planner/prior_summaries_guidance.md"
        )
        _assert_projected(payload["prior_summaries"][1], long_b)
    assert payloads[3]["prior_summaries"][2]["final_text"] == "short note for c"
    assert result.state.summaries[1].final_text == long_b


# ------------------------------------------------------------------ 3. finalize


def test_finalize_request_uses_projection_and_keeps_input_candidates():
    long_a = _long_text("a")
    model = _PlannerModel(_rounds_script([_intent("a")]))
    worker = _BakeryWorker({"a": long_a}, candidates=(_CANDIDATE,))

    # The round limit ends the run after round 1, which is what triggers the finalize call.
    result = _run(model, worker, max_rounds=1)

    assert result.status is RunLifecycleStatus.COMPLETED
    assert result.synthesis_status is SynthesisStatus.COMPLETED
    assert result.final_synthesis == _ASSESSMENT
    [final] = model.finalize_payloads()
    [row] = final["prior_summaries"]
    _assert_projected(row, long_a)
    assert _OK_PREVIEW not in json.dumps(final)
    assert row["discovered_input_candidates"] == to_jsonable([_CANDIDATE])
    assert final["prior_summaries_guidance"] == load_prompt("planner/prior_summaries_guidance.md")
    assert result.state.summaries[0].final_text == long_a
    assert result.state.summaries[0].discovered_input_candidates == (_CANDIDATE,)


# ------------------------------------------------------------------ 4. provider refusal


def _refusal_script(refusing_round, outcome):
    def script(payload):
        index = payload["round_index"]
        if index == refusing_round:
            return outcome
        return _decision("continue", [_intent("a")]) if index < refusing_round else _decision(
            "complete"
        )

    return script


def _request_text(model, position):
    messages, tools = model.requests[position]
    return [(m.role, m.content) for m in messages], tools


def test_provider_refusal_in_a_round_is_surfaced_without_reshaping_the_request():
    long_a = _long_text("a")

    def run(outcome):
        model = _PlannerModel(_refusal_script(2, outcome))
        worker = _BakeryWorker({"a": long_a})
        events = []
        result = _run(model, worker, on_event=events.append)
        return model, worker, result, events

    model, worker, result, events = run(_REFUSAL)
    control, _, control_result, _ = run(_decision("complete"))

    # The harness reports the refusal as a planner error and stops; nothing else runs.
    assert result.status is RunLifecycleStatus.FAILED
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "planner decision did not finish normally" in result.error
    assert "refusal" in result.error
    assert worker.executed == ["a"]
    # Exactly one request per round: the refusal caused no retry, compaction or reroute.
    assert len(model.requests) == 2
    assert model.requests[0] == control.requests[0]
    assert _request_text(model, 1) == _request_text(control, 1)
    payload = model.decision_payloads()[1]
    _assert_projected(payload["prior_summaries"][0], long_a)
    assert "prior_summaries_guidance" in payload
    # The control run, with the same state and an ordinary reply, was not shortened either.
    assert control_result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert not [e for e in events if e.event == "model_error"]


def test_provider_refusal_in_decide_and_finalize_raises_after_a_single_request():
    long_a = _long_text("a")
    state = ExplorationState(_RUN_ID, round_index=1, summaries=(_summary("a", long_a),))
    spec = ObjectiveSpec(_OBJECTIVE)
    refusing = _PlannerModel(lambda payload: _REFUSAL)
    control = _PlannerModel(
        lambda payload: _FINALIZED if payload.get("mode") == "finalize" else _decision("complete")
    )

    with pytest.raises(PlannerError, match="did not finish normally"):
        Planner(refusing, ToolRegistry()).decide(spec, state)
    Planner(control, ToolRegistry()).decide(spec, state)
    assert len(refusing.requests) == 1
    assert refusing.requests == control.requests

    refusing_final = _PlannerModel(lambda payload: _REFUSAL)
    with pytest.raises(PlannerError):
        Planner(refusing_final, ToolRegistry()).finalize(spec, state)
    Planner(control, ToolRegistry()).finalize(spec, state)
    assert len(refusing_final.requests) == 1
    assert refusing_final.requests[0] == control.requests[1]


# ------------------------------------------------------------------ 5. persistence


def test_projection_never_mutates_the_source_summaries():
    long_a = _long_text("a")
    summaries = (
        _summary("a", long_a, candidates=(_CANDIDATE,)),
        _summary("b", _long_text("b"), round_index=2),
    )
    state = ExplorationState(_RUN_ID, round_index=2, summaries=summaries)
    before = copy.deepcopy(summaries)
    spec = ObjectiveSpec(_OBJECTIVE)
    model = _PlannerModel(
        lambda payload: _FINALIZED if payload.get("mode") == "finalize" else _decision("complete")
    )
    planner = Planner(model, ToolRegistry())

    planner.decide(spec, state)
    planner.finalize(spec, state)
    messages = iterative.build_finalize_messages(spec, state, remaining_steps=None)

    assert len(model.requests) == 2 and messages
    assert state.summaries == before
    assert tuple(to_jsonable(s) for s in state.summaries) == tuple(to_jsonable(s) for s in before)
    assert state.summaries[0].final_text == long_a


def _fixed_run(tmp_path, name, *, texts=None):
    texts = {"a": _long_text("a")} if texts is None else texts
    model = _PlannerModel(_rounds_script([_intent("a")]))
    worker = _BakeryWorker(texts)
    root = tmp_path / name
    source = root / _RUN_ID
    source.mkdir(parents=True)
    writer = RunDB(source / NAME)
    writer.initialize(_RUN_ID)
    result = _run(
        model, worker,
        settlement_store=SettlementStore(writer.path),
        on_event=lambda event: writer.append_events([to_jsonable(event)]),
        publish_result=lambda run: _write_engine_reports(run, source),
    )
    return model, result, RunDB(source / NAME)


def test_reports_and_database_are_identical_under_legacy_and_new_projection(
    tmp_path, monkeypatch,
):
    long_a = _long_text("a")
    new_model, new_result, new_db = _fixed_run(tmp_path, "new")
    with monkeypatch.context() as patch:
        patch.setattr(
            iterative, "_project_summary",
            lambda summary, incomplete_ids=frozenset(): (
                _legacy_planner_summary(summary, incomplete_ids), False,
            ),
        )
        old_model, old_result, old_db = _fixed_run(tmp_path, "old")

    # Only the planner request differs: legacy sends the full text, the new one a bounded text.
    assert old_model.decision_payloads()[1]["prior_summaries"][0]["final_text"] == long_a
    assert _MARKER in new_model.decision_payloads()[1]["prior_summaries"][0]["final_text"]

    # (a) the stored state is the same and still holds the full text and the ok preview
    assert to_jsonable(new_result.state) == to_jsonable(old_result.state)
    stored = new_result.state.summaries[0]
    assert stored.final_text == long_a
    assert stored.tool_activities[0].preview == _OK_PREVIEW
    # (b) rendered reports are equal; they never read the planner dict
    new_json = render_report_json(new_result)
    new_md = render_report_markdown(new_result)
    assert new_json == render_report_json(old_result)
    assert new_md == render_report_markdown(old_result)
    # (c) the published SQLite records agree logically, read back through run_db
    for fmt in ("json", "markdown"):
        assert new_db.report(_RUN_ID, fmt) == old_db.report(_RUN_ID, fmt)
    published = json.loads(new_db.report(_RUN_ID, "json"))
    assert published == json.loads(old_db.report(_RUN_ID, "json"))
    [row] = published["state"]["summaries"]
    # The public report omits final_text by design (the Markdown carries a 400-char excerpt)
    # and keeps the ok activity preview untouched by the planner projection.
    assert "final_text" not in row
    assert row["tool_activities"][0]["preview"] == _OK_PREVIEW
    assert long_a[:400].replace("\n", "<br>")[:100] in new_db.report(_RUN_ID, "markdown").decode()
    restored = new_db.result(_RUN_ID)
    [restored_summary] = restored.state.summaries
    assert restored_summary.final_text == ""  # reader default for a field the report omits
    assert restored_summary.tool_activities[0].preview == _OK_PREVIEW
    assert restored.run_id == new_result.run_id == old_db.result(_RUN_ID).run_id


def test_dependent_worker_prerequisite_is_bounded_by_its_own_rule_not_the_projection(
    monkeypatch,
):
    long_a = _long_text("a", 6000)

    def run():
        model = _PlannerModel(
            _rounds_script([_intent("a"), _intent("c", depends_on=["a"])])
        )
        worker = _BakeryWorker({"a": long_a})
        _run(model, worker)
        return model, worker

    new_model, new_worker = run()
    with monkeypatch.context() as patch:
        patch.setattr(
            iterative, "_project_summary",
            lambda summary, incomplete_ids=frozenset(): (
                _legacy_planner_summary(summary, incomplete_ids), False,
            ),
        )
        old_model, old_worker = run()

    ((dep_id, dep_text),) = new_worker.prerequisites["c"]
    assert dep_id == "a"
    assert new_worker.prerequisites == old_worker.prerequisites
    assert dep_text == _bound_prerequisite_text(long_a)
    assert len(dep_text) == 4096 and dep_text.endswith("\n...[truncated]")
    assert dep_text.startswith(long_a[:2000])  # not the 1200-char planner projection
    # The planner saw the bounded text in the same run; the legacy run saw all 6000 chars.
    new_row = new_model.decision_payloads()[1]["prior_summaries"][0]
    assert len(new_row["final_text"]) <= 1200 and _MARKER in new_row["final_text"]
    assert old_model.decision_payloads()[1]["prior_summaries"][0]["final_text"] == long_a
