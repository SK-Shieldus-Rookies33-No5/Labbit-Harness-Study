"""Iteration 51: the run wiring of `ledger_projection`, `ledger_fold_threshold_bytes` and
`core_compat` (experiment-1 -> ExperimentConfig -> ObjectiveSpec -> Planner / engine).

Contract owners: `types.ObjectiveSpec` and `check_ledger_options`, `experiment_validation`
(`_load_ledger_options`), `ExperimentConfig.objective_options` (shared by `run_plan` and
`ui_jobs`), `ui_job_config` (file-only keys survive an unrelated save), `lineage_assembly`
(`lineage_bundle_for`), `core_compat_wiring`, the planner (`planning.Planner`,
`iterative.build_decision_messages` / `validate_decision_payload`) and the engine backstop
(`engine.runtime._core_compat_screen`).

What a failure means for a user: an experiment that opts in silently runs the legacy view (or a
run that does not opt in changes its bytes, breaking prompt caches, fixtures and resumes); a
worker proposal is lost, settled without review, or turned into work (or disclosure) the planner
never decided; a run completes while a proposal is still pending.

Expected values come from the Iteration 51 brief and the intent-lineage-core invariants (no
`prior_intent_refs` injection on adopt/reframe, fd27ccb), never from the code under test. Scripted
models only: nothing here is a provider check.
"""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import lineage_fakes as fx
import pytest
from test_experiment import BASE, write
from test_intent_lineage_integration import (
    HOST,
    LINEAGE,
    TARGET,
    RoundPlanner,
    ScriptWorker,
    _intent,
    _registry,
)
from test_time_budgets import FakePlanner

from base_harness import run_checkpoint
from base_harness.config import LoopLimits
from base_harness.core_compat import CoreCompatError, ProposalLedger, QuestionLedger
from base_harness.core_compat_wiring import (
    DEFAULT_FOLD_THRESHOLD_BYTES,
    CoreCompatState,
    core_intent_alias,
    ledger_projector_for,
    ledger_threshold_bytes,
    placeholder_task_errors,
    proposal_ledger,
    proposal_review_errors,
)
from base_harness.engine import ExplorationEngine
from base_harness.engine.checkpoint import spec_shape_digest
from base_harness.engine.lineage import LINEAGE_OPS
from base_harness.lineage_assembly import lineage_bundle_for
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.planner.iterative import (
    build_decision_messages,
    compute_budgets,
    decision_schema,
    decision_to_json,
)
from base_harness.planner.ledger_folding import FOLDED_SUMMARY_KEY
from base_harness.planner.lineage_payload import LineagePayloadBuilder
from base_harness.planner.projection import SlidingWindowProjector, StablePrefixProjector
from base_harness.protocols import LineageBundle
from base_harness.requirements import CatalogRequirementTracker, NoopRequirementTracker
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.tools import ToolRegistry
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_LEGACY,
    AssurancePolicy,
    EngineStopReason,
    ExplorationState,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    RunLifecycleStatus,
    RunResult,
    ScopeSpec,
    StopReason,
    WorkerExecutionArtifact,
    to_jsonable,
)
from base_harness.worker_profiles import load_snapshot

SECRET = "sk-LEAKED-MODEL-VALUE"
OPTED = {"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 4096,
         "core_compat": True}


def _text(text: str) -> ModelResponse:
    return ModelResponse(Message("assistant", text), FinishReason.STOP)


def task(intent_id: str, goal: str = "Check the login form for SQL injection", **fields: Any,
         ) -> IntentTask:
    return IntentTask(id=intent_id, intent=goal, task=goal, instructions="do", tools=(),
                      max_steps=3, max_tool_calls=2, **fields)


def summary(intent_id: str, round_index: int, proposals=()) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        intent_id=intent_id, worker_run_id=f"w-{intent_id}", round_index=round_index,
        intent="work", target="", stop_reason=StopReason.COMPLETED, final_text="done",
        steps=1, tool_calls=0, progressed=True, proposals=tuple(proposals),
    )


PROPOSAL = {"issue": "The search form echoes its query", "suggestion": "Test it for XSS"}


# ============================================================================ experiment-1


def test_experiment_parses_validates_and_round_trips_the_three_opt_ins(tmp_path) -> None:
    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    assert (plain.ledger_projection, plain.ledger_fold_threshold_bytes, plain.core_compat) == (
        "sliding_window", None, False)
    exported_plain = plain.to_dict()
    assert not set(OPTED) & set(exported_plain)
    declared = load_experiment(write(tmp_path, {**BASE, **OPTED}, "opted.json"))
    assert (declared.ledger_projection, declared.ledger_fold_threshold_bytes,
            declared.core_compat) == ("stable_prefix", 4096, True)
    exported = declared.to_dict()
    assert {key: exported[key] for key in OPTED} == OPTED
    # The export reloads to the same settings, and without them it is the plain export.
    reloaded = load_experiment(write(tmp_path, exported, "again.json"))
    assert reloaded.objective_options() == declared.objective_options()
    for key in OPTED:
        exported.pop(key)
    assert exported == exported_plain
    # Explicit defaults are accepted and exported as absent.
    explicit = load_experiment(write(tmp_path, {
        **BASE, "ledger_projection": "sliding_window", "ledger_fold_threshold_bytes": None,
        "core_compat": False}, "explicit.json"))
    assert explicit.to_dict() == exported_plain
    # A stable_prefix run without a threshold derives one at planning time.
    derived = load_experiment(
        write(tmp_path, {**BASE, "ledger_projection": "stable_prefix"}, "derived.json"))
    assert derived.ledger_fold_threshold_bytes is None


@pytest.mark.parametrize(("extra", "path"), [
    ({"ledger_projection": "rolling"}, "ledger_projection"),
    ({"ledger_projection": 1}, "ledger_projection"),
    ({"ledger_projection": None}, "ledger_projection"),
    ({"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 0},
     "ledger_fold_threshold_bytes"),
    ({"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": -5},
     "ledger_fold_threshold_bytes"),
    ({"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": "4096"},
     "ledger_fold_threshold_bytes"),
    ({"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": True},
     "ledger_fold_threshold_bytes"),
    ({"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 1.5},
     "ledger_fold_threshold_bytes"),
    # The sliding window reads no threshold: setting one there is a configuration error.
    ({"ledger_fold_threshold_bytes": 4096}, "ledger_fold_threshold_bytes"),
    ({"core_compat": "yes"}, "core_compat"),
    ({"core_compat": 1}, "core_compat"),
    ({"core_compat": None}, "core_compat"),
])
def test_experiment_rejects_invalid_opt_ins(tmp_path, extra, path) -> None:
    with pytest.raises(ExperimentError, match=rf"\$\.{path}"):
        load_experiment(write(tmp_path, {**BASE, **extra}, "bad.json"))


@pytest.mark.parametrize("kwargs", [
    {"ledger_projection": "rolling"},
    {"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 0},
    {"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": True},
    {"ledger_fold_threshold_bytes": 10},
    {"core_compat": 1},
])
def test_objective_spec_rejects_invalid_opt_ins_without_echoing_them(kwargs) -> None:
    with pytest.raises(ValueError) as caught:
        ObjectiveSpec("o", **kwargs)
    assert "rolling" not in str(caught.value)


def test_defaults_keep_spec_bytes_and_shape_digest() -> None:
    plain = ObjectiveSpec("o")
    explicit = ObjectiveSpec("o", ledger_projection="sliding_window",
                             ledger_fold_threshold_bytes=None, core_compat=False)
    assert to_jsonable(plain) == to_jsonable(explicit)
    assert not set(OPTED) & set(to_jsonable(plain))
    assert spec_shape_digest(plain) == spec_shape_digest(explicit)
    # Twins: every opt-in binds the resume digest.
    for kwargs in ({"core_compat": True}, {"ledger_projection": "stable_prefix"},
                   {"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 9}):
        assert spec_shape_digest(ObjectiveSpec("o", **kwargs)) != spec_shape_digest(plain)
    assert to_jsonable(ObjectiveSpec("o", **OPTED))["core_compat"] is True


# ============================================================================ UI and CLI


def test_ui_unrelated_save_keeps_the_three_file_only_opt_ins(tmp_path) -> None:
    from tests.test_ui_job_edit_guards import (
        _get,
        _output_fixture,
        _put,
        _server,
        _sheet_edit,
        _stored,
    )

    path = _output_fixture(tmp_path, "j", None, **OPTED)
    with _server(tmp_path) as (_svc, srv):
        status, out = _put(srv, "j", _sheet_edit(tmp_path, _get(srv, "j")))
        assert status == 200, out
    stored = _stored(tmp_path, "j")
    assert stored["objective"].endswith("Edited.")
    assert {key: stored[key] for key in OPTED} == OPTED
    cfg = load_experiment(path)
    assert (cfg.ledger_projection, cfg.ledger_fold_threshold_bytes, cfg.core_compat) == (
        "stable_prefix", 4096, True)


def _capture_engines(monkeypatch) -> list[tuple[ObjectiveSpec, Any]]:
    from base_harness.app import Harness

    built: list[tuple[ObjectiveSpec, Any]] = []
    real = Harness._build_engine

    def recording(self, spec, run_dir, **kwargs):  # noqa: ANN001
        engine = real(self, spec, run_dir, **kwargs)
        built.append((spec, engine))
        return engine

    monkeypatch.setattr(Harness, "_build_engine", recording)
    return built


def _opt_ins(spec: ObjectiveSpec) -> tuple[Any, ...]:
    return (spec.ledger_projection, spec.ledger_fold_threshold_bytes, spec.core_compat)


def test_cli_run_and_ui_start_and_recovery_build_the_same_opted_in_run(
    tmp_path, monkeypatch,
) -> None:
    from base_harness import run_plan
    from base_harness.ui_jobs import UiJobServer
    from tests.test_ui_existing_jobs import _http_json, _ScriptedModel, _write_cli_job
    from tests.test_ui_job_edit_guards import _output_fixture
    from tests.test_ui_jobs_verification_config import OWNER, _recording_service

    built = _capture_engines(monkeypatch)
    job = _write_cli_job(tmp_path / "cli", name="iter51-cli")
    doc = json.loads(job.read_text())
    job.write_text(json.dumps({**doc, **OPTED}))
    run_plan.run_experiment(
        run_plan.load_experiment(job), model=_ScriptedModel(), out_dir=tmp_path / "cli-runs",
        capture_model_exchanges=False,
    )
    (cli_spec, cli_engine), = built
    assert _opt_ins(cli_spec) == ("stable_prefix", 4096, True)
    # The app wiring hands the bundle's projector to the planner and a core_compat holder to
    # the engine.
    assert isinstance(cli_engine._planner.ledger_projector, StablePrefixProjector)
    assert cli_engine._planner.ledger_projector.threshold_bytes == 4096
    assert isinstance(cli_engine.core_compat_state, CoreCompatState)
    assert isinstance(cli_engine.lineage_bundle, LineageBundle)
    assert cli_engine.lineage_bundle.ops is LINEAGE_OPS

    _output_fixture(tmp_path, "j", None, **OPTED)
    service, _harnesses = _recording_service(tmp_path, monkeypatch)
    try:
        with UiJobServer(service, port=0) as server:
            status, out = _http_json(
                f"{server.url}/jobs/j/start", method="POST",
                body={"start_request_id": "req-iter51-wire-0001"},
            )
            assert status == 201, out
            (run_dir,) = (tmp_path / "runs").glob("j-*")
            record = service._authorize_run(OWNER, run_dir.name)
            prepared, binding = service._rebuild_for_recovery(OWNER, record, review=False)
            assert binding is None and prepared is not None
            service._close_unregistered_harness(prepared.harness)
    finally:
        service.close()
    ui_spec = built[1][0]
    assert _opt_ins(ui_spec) == _opt_ins(prepared.spec) == _opt_ins(cli_spec)


def test_default_run_assembles_the_legacy_seams(tmp_path, monkeypatch) -> None:
    from base_harness import run_plan
    from tests.test_ui_existing_jobs import _ScriptedModel, _write_cli_job

    built = _capture_engines(monkeypatch)
    run_plan.run_experiment(
        run_plan.load_experiment(_write_cli_job(tmp_path / "cli", name="iter51-plain")),
        model=_ScriptedModel(), out_dir=tmp_path / "runs", capture_model_exchanges=False,
    )
    (spec, engine), = built
    assert _opt_ins(spec) == ("sliding_window", None, False)
    assert type(engine._planner.ledger_projector) is SlidingWindowProjector
    assert engine.core_compat_state is None


def test_lineage_bundle_follows_the_spec() -> None:
    plain = lineage_bundle_for(ObjectiveSpec("o"))
    assert plain.ops is LINEAGE_OPS
    assert isinstance(plain.payload_builder, LineagePayloadBuilder)
    assert type(plain.projector) is SlidingWindowProjector
    assert isinstance(plain.requirements, NoopRequirementTracker)
    opted = lineage_bundle_for(ObjectiveSpec("o", requirements=("Test login",), **OPTED))
    assert isinstance(opted.projector, StablePrefixProjector)
    assert opted.projector.threshold_bytes == 4096
    assert isinstance(opted.requirements, CatalogRequirementTracker)
    assert [r.id for r in opted.requirements.catalog()] == ["U1"]
    # A fresh projector per run: marker caches are never shared between runs.
    assert lineage_bundle_for(ObjectiveSpec("o", **OPTED)).projector is not opted.projector


def test_fold_threshold_is_explicit_or_derived_from_the_input_budget() -> None:
    assert ledger_threshold_bytes(ObjectiveSpec("o"), 100_000) is None
    stable = ObjectiveSpec("o", ledger_projection="stable_prefix")
    # Half the budget at 3 bytes per token (context_compaction.estimate_wire_tokens).
    assert ledger_threshold_bytes(stable, 100_000) == 150_000
    assert ledger_threshold_bytes(stable, None) == DEFAULT_FOLD_THRESHOLD_BYTES
    assert ledger_threshold_bytes(stable, 0) == DEFAULT_FOLD_THRESHOLD_BYTES
    explicit = ObjectiveSpec("o", ledger_projection="stable_prefix", ledger_fold_threshold_bytes=7)
    assert ledger_threshold_bytes(explicit, 100_000) == 7
    assert type(ledger_projector_for(ObjectiveSpec("o"))) is SlidingWindowProjector


# ============================================================================ stable_prefix run


def _fill(rounds: int) -> dict[int, list[dict[str, Any]]]:
    return {r: [_intent(f"fill{r}", target=f"{TARGET}/api/f{r}")] for r in range(1, rounds + 1)}


def _lineage_run(model: RoundPlanner, spec_kwargs: dict[str, Any], **planner_kwargs: Any):
    planner = Planner(model, _registry(), snapshot=load_snapshot(), **planner_kwargs)
    engine = ExplorationEngine(
        planner, ScriptWorker(), lineage_host=fx.FakeLineageHost(),
        document_reader=lambda _id, _digest: "doc text", assurance_policy=AssurancePolicy(),
    )
    spec = ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(
            max_rounds=max(model.rounds) + 1, max_total_steps=400, max_total_intents=200,
            max_total_tool_calls=400, max_intents_per_round=8, max_run_seconds=None,
            context_mode=LINEAGE, max_consecutive_planner_errors=0,
        ),
        **spec_kwargs,
    )
    result = engine.run(spec, run_id=fx.RUN_ID, on_event=lambda _event: None)
    return model, planner, result


def _markers(payload: dict[str, Any]) -> dict[int, dict[str, Any]]:
    return {row["folded_round"]: row for row in payload["intent_ledger"]
            if isinstance(row, dict) and "folded_round" in row}


def _wire(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


@pytest.mark.parametrize("via", ["spec", "bundle"])
def test_stable_prefix_spec_runs_the_projector_in_a_real_planner_engine_run(via) -> None:
    spec_kwargs = {"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 1}
    planner_kwargs = (
        {} if via == "spec"
        else {"ledger_projector": lineage_bundle_for(ObjectiveSpec("o", **spec_kwargs)).projector}
    )
    model, planner, result = _lineage_run(RoundPlanner(_fill(9)), spec_kwargs, **planner_kwargs)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert isinstance(planner.ledger_projector, StablePrefixProjector)
    payload = model.payloads[9]                       # rounds 1-8 ran; 7 and 8 are recent
    folded = _markers(payload)
    assert folded and {7, 8}.isdisjoint(folded)
    assert payload[FOLDED_SUMMARY_KEY]["projector"] == "stable_prefix"
    # Prefix markers survive later rounds byte for byte.
    for rnd in range(2, 10):
        earlier = _markers(model.payloads[rnd - 1])
        for key, marker in _markers(model.payloads[rnd]).items():
            if key in earlier:
                assert _wire(marker) == _wire(earlier[key])


def test_stable_prefix_without_a_crossed_threshold_sends_the_unfolded_ledger() -> None:
    model, _planner, _ = _lineage_run(
        RoundPlanner(_fill(9)),
        {"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 50_000_000},
    )
    assert not _markers(model.payloads[9])


def test_default_spec_sends_the_same_lineage_bytes_as_an_explicit_sliding_window() -> None:
    default, _, _ = _lineage_run(RoundPlanner(_fill(9)), {})
    explicit, _, _ = _lineage_run(RoundPlanner(_fill(9)), {},
                                  ledger_projector=lineage_bundle_for(ObjectiveSpec("o")).projector)
    assert default.payloads.keys() == explicit.payloads.keys()
    for rnd in default.payloads:
        assert _wire(default.payloads[rnd]) == _wire(explicit.payloads[rnd]), rnd
        assert "pending_proposals" not in default.payloads[rnd]
        assert "folded_round" not in json.dumps(default.payloads[rnd])


# ============================================================================ default parity


def _state() -> ExplorationState:
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1"),))
    return ExplorationState(run_id="r1", round_index=1, decisions=(first,),
                            summaries=(summary("a1", 1),))


def _messages(spec: ObjectiveSpec, state: ExplorationState, **kwargs: Any):
    return build_decision_messages(
        spec, state, _registry(), LoopLimits(), state.round_index + 1,
        compute_budgets(spec, state, None, None, None), **kwargs,
    )


def test_default_config_keeps_payload_schema_and_wire_bytes() -> None:
    state = _state()
    plain = _messages(ObjectiveSpec("o"), state)
    explicit = _messages(ObjectiveSpec("o", ledger_projection="sliding_window",
                                       core_compat=False), state,
                         core_compat_state=CoreCompatState(questions=QuestionLedger()))
    assert [m.content for m in plain] == [m.content for m in explicit]
    assert "pending_proposals" not in json.loads(plain[1].content)
    registry = _registry()
    schema = decision_schema(registry, LoopLimits(), None)
    assert decision_schema(registry, LoopLimits(), None, core_compat=False) == schema
    assert "proposal_reviews" not in schema["properties"]
    assert "proposal_reviews" in decision_schema(
        registry, LoopLimits(), None, core_compat=True)["properties"]
    legacy = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("w1"),))
    assert "proposal_reviews" not in json.loads(decision_to_json(legacy))
    # Checkpoint bodies: the new fields are absent at their defaults and decode when absent.
    body = run_checkpoint.encode(legacy, "A", [])
    assert "proposal_reviews" not in body["c"][1]
    assert run_checkpoint.decode(body) == legacy
    plain_summary = summary("w1", 1)
    stored = run_checkpoint.encode(plain_summary, "A", [])
    assert "proposals" not in stored["c"][1]
    assert run_checkpoint.decode(stored) == plain_summary
    assert "proposals" not in to_jsonable(plain_summary)
    # Twins: set fields are stored and round-trip.
    reviewed = PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("w2"),), proposal_reviews=(
        {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": ("w2",)},))
    assert run_checkpoint.decode(run_checkpoint.encode(reviewed, "A", [])) == reviewed
    proposing = summary("w1", 1, [PROPOSAL])
    assert run_checkpoint.decode(run_checkpoint.encode(proposing, "A", [])) == proposing


# ============================================================================ core_compat planner


def _parse(spec: ObjectiveSpec, state: ExplorationState, data: dict[str, Any]):
    return Planner(ScriptedClient([]), ToolRegistry()).parse_decision(spec, json.dumps(data), state)


def _intent_json(intent_id: str, goal: str = "Check the login form for SQL injection"):
    return {"id": intent_id, "profile_id": "general", "intent": goal, "task": goal,
            "instructions": "do", "max_steps": 3, "max_tool_calls": 0}


CORE = ObjectiveSpec("o", core_compat=True)


@pytest.mark.parametrize("goal", ["task_1", "r1t1", "b1", "  TASK-3 ", "#4", "draft 2"])
def test_core_compat_planner_rejects_placeholder_goals_by_position(goal) -> None:
    data = {"action": "continue", "summary": "go",
            "intents": [_intent_json("ok1"), _intent_json("b1", goal)]}
    with pytest.raises(PlannerError) as caught:
        _parse(CORE, ExplorationState(run_id="r1"), data)
    assert "intents[1].task must state the result" in str(caught.value)
    # Twin: the same placeholder passes outside core_compat, a real goal passes inside it.
    assert _parse(ObjectiveSpec("o"), ExplorationState(run_id="r1"), data).intents[1].task
    good = {**data, "intents": [_intent_json("ok1"), _intent_json("b1", "Map the API routes")]}
    assert len(_parse(CORE, ExplorationState(run_id="r1"), good).intents) == 2


def _proposal_state(profile: str = "general", **intent_fields: Any) -> ExplorationState:
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go",
                            (task("a1", profile_id=profile, **intent_fields),))
    return ExplorationState(run_id="r1", round_index=1, decisions=(first,),
                            summaries=(summary("a1", 1, [PROPOSAL]),))


def test_core_compat_payload_surfaces_pending_proposals_last() -> None:
    state = _proposal_state()
    payload = json.loads(_messages(CORE, state)[1].content)
    assert list(payload)[-1] == "pending_proposals"
    assert payload["pending_proposals"] == [{"id": "P1", "origin": "a1", **PROPOSAL}]
    attached = json.loads(_messages(CORE, state, core_compat_state=CoreCompatState(
        questions=QuestionLedger()))[1].content)
    assert attached["question_ledger"] == {"question_ledger": {}, "drafts": []}
    # Requirements (U<n>) and questions (Q<n>) stay separate keys.
    assert "requirements" not in attached and "requirement_progress" not in attached


def test_core_compat_planner_refuses_premature_complete_and_accepts_a_review() -> None:
    state = _proposal_state()
    complete = {"action": "complete", "summary": "done", "intents": [],
                "proposed_outcome": "achieved"}
    with pytest.raises(PlannerError, match="complete is refused while worker proposals"):
        _parse(CORE, state, complete)
    deferred = {**complete, "proposal_reviews": [
        {"proposal_id": "P1", "verdict": "defer", "reason": "later"}]}
    with pytest.raises(PlannerError, match="defer is not allowed on complete"):
        _parse(CORE, state, deferred)
    rejected = {**complete, "proposal_reviews": [
        {"proposal_id": "P1", "verdict": "reject", "reason": "out of scope"}]}
    assert _parse(CORE, state, rejected).proposal_reviews == (
        {"proposal_id": "P1", "verdict": "reject", "reason": "out of scope"},)
    # A continue must review it too; adopt must name an intent issued in this decision.
    bare = {"action": "continue", "summary": "go", "intents": [_intent_json("b1")]}
    with pytest.raises(PlannerError, match="pending proposal P1 has no review"):
        _parse(CORE, state, bare)
    foreign = {**bare, "proposal_reviews": [
        {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": ["zz9"]}]}
    with pytest.raises(PlannerError, match="must name intents issued in this decision"):
        _parse(CORE, state, foreign)
    adopted = {**bare, "proposal_reviews": [
        {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": ["b1"]}]}
    parsed = _parse(CORE, state, adopted)
    assert parsed.intents[0].prior_intent_refs == ()
    assert json.loads(decision_to_json(parsed))["proposal_reviews"] == [
        {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": ["b1"]}]


def test_core_compat_review_errors_never_echo_model_values() -> None:
    data = {"action": "continue", "summary": "go", "intents": [_intent_json("b1")],
            "proposal_reviews": [
                {"proposal_id": SECRET, "verdict": SECRET, "reason": "r",
                 "intent_ids": [SECRET, SECRET], SECRET: 1},
            ]}
    with pytest.raises(PlannerError) as caught:
        _parse(CORE, _proposal_state(), data)
    text = str(caught.value)
    assert SECRET not in text
    assert "proposal_reviews.0.proposal_id: pattern" in text
    assert "proposal_reviews.0.verdict: enum" in text


def test_proposals_from_private_producers_never_reach_the_planner() -> None:
    for state in (_proposal_state("auth_tamper"), _proposal_state(inputs=("doc1",))):
        payload = json.loads(_messages(CORE, state)[1].content)
        assert payload["pending_proposals"] == []
        assert PROPOSAL["issue"] not in json.dumps(payload)
        complete = {"action": "complete", "summary": "done", "intents": [],
                    "proposed_outcome": "achieved"}
        assert _parse(CORE, state, complete).action is PlannerAction.COMPLETE


def test_proposal_ledger_replays_the_recorded_history() -> None:
    decisions = (
        PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1"), task("a2"))),
        PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("b1"),), proposal_reviews=(
            {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": ("b1",)},
            {"proposal_id": "P2", "verdict": "defer", "reason": "later"},
        )),
    )
    summaries = (summary("a1", 1, [PROPOSAL]), summary("a2", 1, [PROPOSAL]),
                 summary("b1", 2, [PROPOSAL]))
    ledger = proposal_ledger(decisions, summaries)
    assert ledger.status("P1") == "adopted" and ledger.bound_intents("P1") == ("b1",)
    assert [p.id for p in ledger.pending()] == ["P2", "P3"]
    # Review round 1 (P1 3): a review of an unknown proposal is ignored on replay, and an
    # adopt naming an intent the decision did not record (budget fit or admission dropped it)
    # leaves the proposal pending instead of trusting the dropped ID.
    dropped = (decisions[0], PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("b2"),),
               proposal_reviews=(
                   {"proposal_id": "P9", "verdict": "reject", "reason": "r"},
                   {"proposal_id": "P1", "verdict": "adopt", "reason": "r",
                    "intent_ids": ("b1",)},
                   {"proposal_id": "P2", "verdict": "reject", "reason": "r"},
               )))
    replayed = proposal_ledger(dropped, summaries[:2])
    assert replayed.status("P1") == "pending" and replayed.status("P2") == "rejected"
    # A malformed recorded review still does not replay.
    forged = (decisions[0], PlannerDecision(2, PlannerAction.CONTINUE, "go", (),
              proposal_reviews=({"proposal_id": "P1", "verdict": SECRET, "reason": "r"},)))
    with pytest.raises(ValueError):
        proposal_ledger(forged, summaries[:2])


def test_proposal_review_binds_only_the_exact_original_id() -> None:
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a"),))
    origin = summary("a", 1, [PROPOSAL])
    original = "_draft"
    alias = core_intent_alias(original)
    ledger = proposal_ledger([first], [origin])
    for issued, other in ((alias, original), (original, alias)):
        review = {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": [issued]}
        good = PlannerDecision(2, PlannerAction.CONTINUE, "go", (task(issued),),
                               proposal_reviews=(review,))
        ran = (origin, summary(issued, 2))
        assert not proposal_review_errors(ledger, good)
        assert proposal_ledger([first, good], ran).bound_intents("P1") == (issued,)
        crossed = replace(good, proposal_reviews=({**review, "intent_ids": [other]},))
        errors = proposal_review_errors(ledger, crossed)
        assert errors and all(original not in e and alias not in e for e in errors)
        with pytest.raises(CoreCompatError, match=r"proposal_reviews\[0\]"):
            proposal_ledger([first, crossed], ran)
        collision = replace(good, intents=(task(issued), task(other)))
        assert proposal_review_errors(ledger, collision)
        with pytest.raises(CoreCompatError, match="alias"):
            proposal_ledger([first, collision], (*ran, summary(other, 2)))
        later = PlannerDecision(3, PlannerAction.CONTINUE, "go", (task(other),))
        recorded = proposal_ledger([first, good], ran)
        assert proposal_review_errors(recorded, later)
        with pytest.raises(CoreCompatError, match="alias"):
            proposal_ledger([first, good, later], ran)


def test_proposal_history_order_is_checked_before_assigning_ids() -> None:
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a"), task("b")))
    reject = {"proposal_id": "P2", "verdict": "reject", "reason": "r"}
    second = PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("c"),),
                             proposal_reviews=(reject,))
    a, b, c = summary("a", 1, [PROPOSAL]), summary("b", 1, [PROPOSAL]), summary("c", 2)
    history = (first, second)
    ledger = proposal_ledger(history, (a, b, c), allowed=lambda origin, row: origin != "a")
    assert not ledger.pending() and ledger.status("P2") == "rejected"
    for rows in ((c, a, b), (b, a, c), (a, a, c)):
        with pytest.raises(CoreCompatError, match=r"summaries\[1\]"):
            proposal_ledger(history, rows)
    with pytest.raises(CoreCompatError, match=r"decisions\[1\]"):
        proposal_ledger(history[::-1], (a, b, c))
    with pytest.raises(CoreCompatError, match=r"proposal_reviews\[0\]"):
        proposal_ledger(history, (a, c))
    # A dependency may legitimately put a later-declared task in an earlier wave.
    dependent = replace(first, intents=(task("b", depends_on=("a",)), task("a")))
    assert proposal_ledger([dependent], (a, b)).origins == {"P1": "a", "P2": "b"}
    with pytest.raises(CoreCompatError, match=r"summaries\[0\]"):
        proposal_ledger([dependent], (b,))


@pytest.mark.parametrize(("action", "verdict", "duplicate"), [
    (PlannerAction.CONTINUE, "reject", False),
    (PlannerAction.CONTINUE, "adopt", True),
    (PlannerAction.COMPLETE, "adopt", False),
    (PlannerAction.ABORT, "reframe", False),
    (PlannerAction.COMPLETE, "defer", False),
])
def test_replay_rejects_the_same_invalid_transitions_as_live(action, verdict, duplicate):
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a"),))
    origin = summary("a", 1, [PROPOSAL])
    review = {"proposal_id": "P1", "verdict": verdict, "reason": "r",
              "intent_ids": [] if verdict == "defer" else ["b"]}
    decision = PlannerDecision(2, action, "go", (task("b"),),
                               proposal_reviews=(review,) * (1 + duplicate))
    ledger = proposal_ledger([first], [origin])
    assert proposal_review_errors(ledger, decision)
    assert ledger.status("P1") == "pending"
    with pytest.raises(CoreCompatError, match=rf"proposal_reviews\[{int(duplicate)}\]"):
        proposal_ledger([first, decision], [origin, summary("b", 2)])


def test_proposal_history_owns_rows_and_preserves_checkpoint_replay() -> None:
    proposal = dict(PROPOSAL)
    review = {"proposal_id": "P1", "verdict": "reframe", "reason": "r", "intent_ids": ["b"]}
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a"),))
    second = PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("b"),),
                             proposal_reviews=(review,))
    origin = summary("a", 1, [proposal])
    before = run_checkpoint.encode((second, origin), "A", [])
    review["intent_ids"].clear()
    proposal.clear()
    with pytest.raises(TypeError):
        second.proposal_reviews[0]["verdict"] = "reject"
    with pytest.raises(TypeError):
        origin.proposals[0]["issue"] = "changed"
    assert run_checkpoint.encode((second, origin), "A", []) == before
    restored, restored_origin = run_checkpoint.decode(before)
    ledger = proposal_ledger([first, restored], [restored_origin, summary("b", 2)])
    assert ledger.status("P1") == "reframed" and ledger.bound_intents("P1") == ("b",)
    assert ledger.proposal("P1").issue == PROPOSAL["issue"]


def test_placeholder_check_names_positions_only() -> None:
    errors = placeholder_task_errors((task("a1"), task(SECRET, SECRET)))
    assert errors == [
        "intents[1].task must state the result the worker has to reach, not an intent"
        " identifier or a placeholder such as task_1 or r1t1"]


# ============================================================================ core_compat engine


class ProposingWorker:
    """Engine-level worker double: each listed intent reports the given proposals."""

    def __init__(self, proposals: dict[str, list[dict[str, Any]]]) -> None:
        self.proposals = proposals
        self.executed: list[str] = []

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        self.executed.append(intent.id)
        result = RunResult("w", intent.task, StopReason.COMPLETED, "done", (), 1, 0, "", "")
        item = IntentExecutionSummary(
            intent_id=intent.id, worker_run_id=f"w-{intent.id}", round_index=round_index,
            intent=intent.intent, target=intent.target, stop_reason=StopReason.COMPLETED,
            final_text="done", steps=1, tool_calls=0, progressed=True,
            proposals=tuple(self.proposals.get(intent.id, ())),
        )
        return WorkerExecutionArtifact(intent.id, f"w-{intent.id}", result, "", "", summary=item)


def _decision_json(action: str, intents=(), reviews=None) -> ModelResponse:
    body: dict[str, Any] = {"action": action, "summary": action, "intents": list(intents)}
    if action != "continue":
        body["proposed_outcome"] = "achieved"
    if reviews is not None:
        body["proposal_reviews"] = reviews
    return _text(json.dumps(body))


def _core_run(responses, worker, *, core_compat: bool = True, holder=None):
    model = ScriptedClient(responses)
    planner = Planner(model, _registry(), snapshot=load_snapshot())
    engine = ExplorationEngine(planner, worker, assurance_policy=AssurancePolicy(),
                               core_compat_state=holder)
    spec = ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(max_rounds=4, max_run_seconds=None,
                                   max_consecutive_planner_errors=0),
        core_compat=core_compat,
    )
    return engine.run(spec), model, engine


def _payloads(model: ScriptedClient) -> list[dict[str, Any]]:
    return [json.loads(messages[1].content) for messages, _tools in model.calls]


def test_core_compat_real_planner_engine_run_reviews_a_proposal_before_completing() -> None:
    worker = ProposingWorker({"a1": [PROPOSAL]})
    complete_unreviewed = _decision_json("complete")
    responses = [
        _decision_json("continue", [_intent_json("a1", "task_1")]),          # placeholder
        _decision_json("continue", [_intent_json("a1")]),
        complete_unreviewed,                                                 # P1 pending
        _decision_json("complete", reviews=[
            {"proposal_id": "P1", "verdict": "reject", "reason": "already covered"}]),
    ]
    result, model, engine = _core_run(responses, worker)
    assert result.status is RunLifecycleStatus.COMPLETED, result.error
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert worker.executed == ["a1"]
    retry_texts = [messages[-1].content for messages, _ in model.calls[1:]]
    assert any("intents[0].task must state the result" in text for text in retry_texts)
    assert any("complete is refused while worker proposals are pending" in text
               for text in retry_texts)
    payloads = _payloads(model)
    assert payloads[2]["pending_proposals"] == [{"id": "P1", "origin": "a1", **PROPOSAL}]
    state = engine.core_compat_state
    assert isinstance(state, CoreCompatState)
    assert state.proposals.status("P1") == "rejected" and not state.proposals.pending()
    final = result.state.decisions[-1]
    assert final.proposal_reviews == (
        {"proposal_id": "P1", "verdict": "reject", "reason": "already covered"},)


def test_core_compat_adopt_binds_intents_without_injecting_prior_refs() -> None:
    holder = CoreCompatState(questions=QuestionLedger())
    worker = ProposingWorker({"a1": [PROPOSAL]})
    responses = [
        _decision_json("continue", [_intent_json("a1")]),
        _decision_json("continue", [_intent_json("b1", "Test the search form for XSS")],
                       reviews=[{"proposal_id": "P1", "verdict": "adopt", "reason": "worth it",
                                 "intent_ids": ["b1"]}]),
        _decision_json("complete"),
    ]
    result, _model, engine = _core_run(responses, worker, holder=holder)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED, result.error
    assert engine.core_compat_state is holder                 # caller-owned holder is used
    assert holder.questions is not None and holder.questions.questions() == ()
    assert holder.proposals.status("P1") == "adopted"
    assert holder.proposals.bound_intents("P1") == ("b1",)
    adopted = result.state.decisions[1].intents[0]
    assert adopted.id == "b1" and adopted.prior_intent_refs == ()


def _engine_run(decisions, worker, *, core_compat: bool = True):
    engine = ExplorationEngine(FakePlanner(list(decisions)), worker)
    spec = ObjectiveSpec("offline", core_compat=core_compat,
                         constraints=RunConstraints(max_rounds=4, max_run_seconds=None))
    return engine.run(spec), engine


def test_engine_backstop_refuses_placeholders_and_unreviewed_complete_from_any_planner() -> None:
    placeholder = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1", SECRET),
                                                                       task("a2", "a2")))
    result, _ = _engine_run([placeholder], ProposingWorker({}))
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "intents[1].task" in result.error and SECRET not in result.error
    # Twin: outside core_compat the same decision runs.
    plain, _ = _engine_run([placeholder, PlannerDecision(2, PlannerAction.COMPLETE, "done")],
                           ProposingWorker({}), core_compat=False)
    assert plain.stop_reason is EngineStopReason.PLANNER_COMPLETED

    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1"),))
    premature = PlannerDecision(2, PlannerAction.COMPLETE, "done", proposed_outcome="achieved")
    refused, _ = _engine_run([first, premature], ProposingWorker({"a1": [PROPOSAL]}))
    assert refused.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "pending" in refused.error
    reviewed = PlannerDecision(2, PlannerAction.COMPLETE, "done", proposed_outcome="achieved",
                               proposal_reviews=({"proposal_id": "P1", "verdict": "reject",
                                                  "reason": "no"},))
    done, engine = _engine_run([first, reviewed], ProposingWorker({"a1": [PROPOSAL]}))
    assert done.stop_reason is EngineStopReason.PLANNER_COMPLETED, done.error
    assert engine.core_compat_state.proposals.status("P1") == "rejected"


def test_engine_fails_closed_on_invalid_reviews_before_any_decision_event() -> None:
    """Review round 1 (P1 2): an invalid review on a continue is not stripped; the decision is
    refused before PLANNER_DECISION names it and before anything records it."""
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1"),))
    forged = PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("b1"),), proposal_reviews=(
        {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": ("ghost",)},))
    stop = PlannerDecision(3, PlannerAction.ABORT, "stop", proposed_outcome="incomplete")
    events: list[Any] = []
    engine = ExplorationEngine(FakePlanner([first, forged, stop]),
                               ProposingWorker({"a1": [PROPOSAL]}))
    result = engine.run(
        ObjectiveSpec("offline", core_compat=True,
                      constraints=RunConstraints(max_rounds=4, max_run_seconds=None)),
        on_event=events.append,
    )
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "must name intents issued in this decision" in result.error
    assert "ghost" not in result.error
    decided = [e.round_index for e in events if e.event == "planner_decision"]
    assert decided == [1], decided
    assert len(result.state.decisions) == 1
    assert [p.id for p in engine.core_compat_state.proposals.pending()] == ["P1"]
    # Twin: an invalid review on an abort is refused the same way.
    bad_abort = replace(stop, round_index=2, proposal_reviews=(
        {"proposal_id": "P7", "verdict": "reject", "reason": "r"},))
    aborted, _ = _engine_run([first, bad_abort], ProposingWorker({"a1": [PROPOSAL]}))
    assert aborted.stop_reason is EngineStopReason.PLANNER_ERROR


def test_engine_drops_proposals_outside_core_compat_and_from_private_producers() -> None:
    decisions = [
        PlannerDecision(1, PlannerAction.CONTINUE, "go", (
            task("a1"), task("p1", profile_id="auth_tamper"), task("d1", inputs=("doc1",)))),
        PlannerDecision(2, PlannerAction.COMPLETE, "done", proposed_outcome="achieved"),
    ]
    worker = ProposingWorker({"a1": [PROPOSAL], "p1": [PROPOSAL], "d1": [PROPOSAL]})
    plain, engine = _engine_run(decisions, worker, core_compat=False)
    assert plain.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert all(not s.proposals for s in plain.state.summaries)
    assert engine.core_compat_state is None
    worker = ProposingWorker({"p1": [PROPOSAL], "d1": [PROPOSAL, {"issue": SECRET}]})
    private, engine = _engine_run(decisions, worker)
    # Only private producers proposed: nothing is pending, so complete passes.
    assert private.stop_reason is EngineStopReason.PLANNER_COMPLETED, private.error
    assert all(not s.proposals for s in private.state.summaries)
    assert not engine.core_compat_state.proposals.pending()


def test_core_compat_state_holder_defaults() -> None:
    holder = CoreCompatState()
    assert isinstance(holder.proposals, ProposalLedger)
    assert holder.questions is None and holder.access is None
    assert holder.question_view(1) is None


class ProposingScriptWorker(ScriptWorker):
    """The lineage worker double, plus one proposal from each listed intent."""

    def __init__(self, proposing: set[str]) -> None:
        super().__init__()
        self.proposing = proposing

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        from dataclasses import replace

        artifact = super().execute_intent(intent, run_id=run_id, round_index=round_index,
                                          **kwargs)
        if intent.id not in self.proposing:
            return artifact
        return replace(artifact, summary=replace(artifact.summary, proposals=(PROPOSAL,)))


def test_core_compat_lineage_run_surfaces_and_settles_a_proposal() -> None:
    rounds = {
        1: [_intent("a1")],
        2: {"intents": [_intent("b1")], "proposal_reviews": [
            {"proposal_id": "P1", "verdict": "reject", "reason": "covered by b1"}]},
    }
    model = RoundPlanner(rounds)
    planner = Planner(model, _registry(), snapshot=load_snapshot())
    engine = ExplorationEngine(
        planner, ProposingScriptWorker({"a1"}), lineage_host=fx.FakeLineageHost(),
        document_reader=lambda _id, _digest: "doc text", assurance_policy=AssurancePolicy(),
    )
    spec = ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(
            max_rounds=4, max_total_steps=400, max_total_intents=20, max_total_tool_calls=400,
            max_run_seconds=None, context_mode=LINEAGE, max_consecutive_planner_errors=0,
        ),
        core_compat=True,
    )
    result = engine.run(spec, run_id=fx.RUN_ID, on_event=lambda _event: None)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED, result.error
    assert list(model.payloads[1])[-1] == "pending_proposals"
    assert model.payloads[1]["pending_proposals"] == []
    assert model.payloads[2]["pending_proposals"] == [{"id": "P1", "origin": "a1", **PROPOSAL}]
    assert model.payloads[3]["pending_proposals"] == []
    assert engine.core_compat_state.proposals.status("P1") == "rejected"


# ============================================================================ review round 1


class _Exclusion:
    def __init__(self, ids=(), texts=()) -> None:
        self.ids, self.texts = set(ids), tuple(texts)

    def excluded_identifier(self, value: str) -> bool:
        return value.split(":", 1)[-1] in self.ids

    def excluded(self, value: str) -> bool:
        return any(text in value for text in self.texts)


def _record(intent_id: str, *, visibility: str = "shareable", redacted: bool = False,
            profile: str = "general", skip: str = "") -> SimpleNamespace:
    from base_harness.intent_context import SkipKind, Visibility

    return SimpleNamespace(intent_id=intent_id, visibility=Visibility(visibility),
                           redacted=redacted, profile_id=profile,
                           card=SimpleNamespace(skip_kind=SkipKind(skip)))


def _round_input(records, exclusion=None) -> SimpleNamespace:
    return SimpleNamespace(exclusion=exclusion or _Exclusion(),
                           snapshot=SimpleNamespace(records=tuple(records)))


def test_proposals_of_hidden_or_excluded_origins_are_never_surfaced() -> None:
    """Review round 1 (P1 1): private, not clean, redacted, skipped, excluded-ID and
    excluded-text proposals never enter the ledger, so their raw text cannot be shown."""
    from base_harness.core_compat_wiring import lineage_proposal_filter, pending_proposal_view

    ids = ["ok", "nc", "rd", "sk", "ex", "tx", "pv"]
    decisions = (PlannerDecision(1, PlannerAction.CONTINUE, "go",
                                 tuple(task(i) for i in ids)),)
    secret_row = {"issue": f"leak {SECRET}", "suggestion": "s"}
    summaries = tuple(
        summary(i, 1, [secret_row if i == "tx" else {**PROPOSAL, "issue": f"issue {i}"}])
        for i in ids
    )
    round_input = _round_input([
        _record("ok"), _record("nc", visibility="not_clean"), _record("rd", redacted=True),
        _record("sk", skip="unstarted"), _record("ex"), _record("tx"),
        _record("pv", profile="auth_tamper"),
    ], _Exclusion(ids={"ex"}, texts=(SECRET,)))
    ledger = proposal_ledger(decisions, summaries,
                             allowed=lineage_proposal_filter(round_input))
    view = pending_proposal_view(ledger, {"ok"})
    assert view == [{"id": "P1", "origin": "ok", **PROPOSAL, "issue": "issue ok"}]
    # IDs stay stable: the screened proposals still consumed P2..P7.
    later = proposal_ledger(decisions, (*summaries, summary("zz", 2, [PROPOSAL])),
                            allowed=lineage_proposal_filter(round_input))
    assert [p.id for p in later.pending()] == ["P1"]
    # A pending row whose origin the payload does not show keeps only its host ID.
    assert pending_proposal_view(ledger, set()) == [{"id": "P1", "withheld": True}]
    assert lineage_proposal_filter(None) is None


def test_duplicate_keys_in_proposal_reviews_are_not_echoed() -> None:
    """Review round 1 (P1 5): a repeated model key is withheld in the error and events."""
    body = ('{"action": "continue", "summary": "go", "intents": [], "proposal_reviews": '
            f'[{{"proposal_id": "P1", "{SECRET}": 1, "{SECRET}": 2, "verdict": "reject", '
            '"reason": "r"}]}')
    with pytest.raises(PlannerError) as caught:
        Planner(ScriptedClient([]), ToolRegistry()).parse_decision(
            CORE, body, ExplorationState(run_id="r1"))
    assert SECRET not in str(caught.value)
    assert "duplicate JSON key (name withheld)" in str(caught.value)
    named = ('{"action": "continue", "summary": "go", "intents": [], "proposal_reviews": '
             '[{"proposal_id": "P1", "verdict": "reject", "verdict": "adopt", "reason": "r"}]}')
    with pytest.raises(PlannerError, match="duplicate JSON key: verdict"):
        Planner(ScriptedClient([]), ToolRegistry()).parse_decision(
            CORE, named, ExplorationState(run_id="r1"))
    # Through a real planner run: the model_error event and the retry prompt withhold it.
    events: list[Any] = []
    model = ScriptedClient([_text(body), _decision_json("complete")])
    planner = Planner(model, _registry(), snapshot=load_snapshot())
    engine = ExplorationEngine(planner, ProposingWorker({}), assurance_policy=AssurancePolicy())
    result = engine.run(ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(max_rounds=2, max_run_seconds=None), core_compat=True,
    ), on_event=events.append)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED, result.error
    assert SECRET not in json.dumps([to_jsonable(e) for e in events], default=str)
    # The retry prompt (the host's feedback after the model's own reply) withholds it.
    assert SECRET not in model.calls[1][0][-1].content


def test_replay_accepts_underscore_ids_and_queues_past_the_pending_cap() -> None:
    """Review round 1 (edge 6a)."""
    from base_harness.core_compat_wiring import MAX_PENDING_PROPOSALS, pending_proposal_view

    underscore = (PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("_a1"),)),
                  PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("_b1"),),
                                  proposal_reviews=({"proposal_id": "P1", "verdict": "adopt",
                                                     "reason": "r", "intent_ids": ("_b1",)},)))
    ledger = proposal_ledger(underscore[:1], (summary("_a1", 1, [PROPOSAL]),))
    assert pending_proposal_view(ledger) == [{"id": "P1", "origin": "_a1", **PROPOSAL}]
    adopted = {"action": "continue", "summary": "go", "intents": [_intent_json("_b1")],
               "proposal_reviews": [{"proposal_id": "P1", "verdict": "adopt", "reason": "r",
                                     "intent_ids": ["_b1"]}]}
    state = ExplorationState(run_id="r1", round_index=1, decisions=underscore[:1],
                             summaries=(summary("_a1", 1, [PROPOSAL]),))
    assert _parse(CORE, state, adopted).proposal_reviews[0]["intent_ids"] == ("_b1",)
    ran = (summary("_a1", 1, [PROPOSAL]), summary("_b1", 2))
    assert proposal_ledger(underscore, ran).status("P1") == "adopted"

    ids = [f"m{i}" for i in range(18)]                     # 18 x 4 = 72 proposals
    many = (PlannerDecision(1, PlannerAction.CONTINUE, "go", tuple(task(i) for i in ids)),)
    rows = [{"issue": f"i{n}", "suggestion": "s"} for n in range(4)]
    summaries = tuple(summary(i, 1, rows) for i in ids)
    big = proposal_ledger(many, summaries)
    assert len(big.pending()) == MAX_PENDING_PROPOSALS == 64
    assert [p.id for p in big.queued] == [f"P{n}" for n in range(65, 73)]
    # P65 was queued. Rejecting P64 cannot make P65 reviewable in that same decision.
    boundary = PlannerDecision(2, PlannerAction.CONTINUE, "go", proposal_reviews=tuple(
        {"proposal_id": pid, "verdict": "reject", "reason": "r"} for pid in ("P64", "P65")
    ))
    replay = proposal_ledger((*many, boundary), summaries)
    assert replay.status("P64") == "rejected" and replay.status("P65") == "pending"
    assert replay.origins["P65"] == "m16" and replay.queued[0].id == "P66"
    state = ExplorationState(run_id="r1", round_index=1, decisions=many, summaries=summaries)
    payload = json.loads(_messages(CORE, state)[1].content)
    assert len(payload["pending_proposals"]) == 64 and payload["pending_proposals_queued"] == 8
    reject_all = [{"proposal_id": f"P{n}", "verdict": "reject", "reason": "r"}
                  for n in range(1, 65)]
    complete = {"action": "complete", "summary": "done", "intents": [],
                "proposed_outcome": "achieved", "proposal_reviews": reject_all}
    with pytest.raises(PlannerError, match="still queued"):
        _parse(CORE, state, complete)
    cont = {"action": "continue", "summary": "go", "intents": [_intent_json("n1")],
            "proposal_reviews": reject_all}
    parsed = _parse(CORE, state, cont)
    after = proposal_ledger((*many, replace(parsed, round_index=2)), summaries)
    assert [p.id for p in after.pending()] == [f"P{n}" for n in range(65, 73)]
    assert not after.queued


def test_engine_adopt_of_a_fit_dropped_intent_leaves_the_proposal_pending() -> None:
    """Review round 1 (P1 3) through the engine: the budget fit keeps one intent per round, so
    the adopted b2 is never dispatched and P1 stays pending."""
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1"),))
    adopt = PlannerDecision(2, PlannerAction.CONTINUE, "go",
                            (task("b1"), task("b2", "Map the admin API routes")),
                            proposal_reviews=({"proposal_id": "P1", "verdict": "adopt",
                                               "reason": "r", "intent_ids": ("b2",)},))
    stop = PlannerDecision(3, PlannerAction.ABORT, "stop", proposed_outcome="incomplete",
                           proposal_reviews=({"proposal_id": "P1", "verdict": "defer",
                                              "reason": "later"},))
    worker = ProposingWorker({"a1": [PROPOSAL]})
    engine = ExplorationEngine(FakePlanner([first, adopt, stop]), worker)
    result = engine.run(ObjectiveSpec("offline", core_compat=True, constraints=RunConstraints(
        max_rounds=4, max_run_seconds=None, max_intents_per_round=1)))
    assert result.stop_reason is EngineStopReason.PLANNER_ABORTED, result.error
    assert "b2" not in worker.executed
    recorded = proposal_ledger(result.state.decisions, result.state.summaries)
    assert recorded.status("P1") == "pending"


def test_sweep_fallback_does_not_restore_complete_while_a_proposal_is_open() -> None:
    """Review round 1 (P1 4): the held COMPLETE of a sweep is dropped when a proposal arrived
    during the sweep and is still open; without one it is kept."""
    from base_harness.engine.runtime import _core_compat_open_proposals

    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1"),))
    acc = SimpleNamespace(decisions=(first,), summaries=(summary("a1", 1, [PROPOSAL]),))
    assert _core_compat_open_proposals(acc) is True
    quiet = SimpleNamespace(decisions=(first,), summaries=(summary("a1", 1),))
    assert _core_compat_open_proposals(quiet) is False
    # Review round 2 (P1-1): the check reads the live history, so a proposal from a sweep
    # worker whose record is not in any earlier round input still counts as open.
    sweep = PlannerDecision(2, PlannerAction.CONTINUE, "sweep", (task("s1", "Re-check X"),),
                            proposal_reviews=({"proposal_id": "P1", "verdict": "reject",
                                               "reason": "r"},))
    fresh = SimpleNamespace(decisions=(first, sweep),
                            summaries=(summary("a1", 1, [PROPOSAL]), summary("s1", 2, [PROPOSAL])))
    assert _core_compat_open_proposals(fresh) is True


def test_sweep_end_of_run_check_is_wired_before_the_held_complete_is_restored() -> None:
    import inspect

    from base_harness.engine import runtime

    source = inspect.getsource(runtime.ExplorationEngine._run_observed)
    guard = source.index("_core_compat_open_proposals(acc)")
    assert guard < source.index("restore_sweep_outcome(state)")


def test_reused_planner_resolves_the_projector_per_run() -> None:
    """Review round 1 (edge 6b): a Planner reused for a default run after a stable_prefix run
    goes back to the sliding window, and each stable_prefix run gets a fresh projector."""
    stable = {"ledger_projection": "stable_prefix", "ledger_fold_threshold_bytes": 1}
    first = RoundPlanner(_fill(3))
    _model, planner, _ = _lineage_run(first, stable)
    stable_projector = planner.ledger_projector
    assert isinstance(stable_projector, StablePrefixProjector)

    def again(spec_kwargs, run_id):
        model = RoundPlanner(_fill(3))
        planner._model = model
        planner._round_session = type(planner._round_session)(model, enabled=False)
        engine = ExplorationEngine(
            planner, ScriptWorker(), lineage_host=fx.FakeLineageHost(),
            document_reader=lambda _id, _digest: "doc text", assurance_policy=AssurancePolicy(),
        )
        spec = ObjectiveSpec(
            "Assess the target",
            scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
            constraints=RunConstraints(
                max_rounds=4, max_total_steps=400, max_total_intents=200,
                max_total_tool_calls=400, max_intents_per_round=8, max_run_seconds=None,
                context_mode=LINEAGE, max_consecutive_planner_errors=0,
            ),
            **spec_kwargs,
        )
        engine.run(spec, run_id=run_id, on_event=lambda _event: None)
        return model

    plain = again({}, fx.RUN_ID)
    assert type(planner.ledger_projector) is SlidingWindowProjector
    reference, _, _ = _lineage_run(RoundPlanner(_fill(3)), {})
    assert {k: _wire(v) for k, v in plain.payloads.items()} == {
        k: _wire(v) for k, v in reference.payloads.items()}
    again(stable, fx.RUN_ID)
    assert isinstance(planner.ledger_projector, StablePrefixProjector)
    assert planner.ledger_projector is not stable_projector


# ============================================================================ review round 2


def test_replay_counts_only_intents_that_actually_ran() -> None:
    """R2 P1-2: an intent the decision recorded but that never ran (permission denied,
    admission rejected, cancelled) has no summary of its round and binds no adopt."""
    decisions = (
        PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1"),)),
        PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("b1"),), proposal_reviews=(
            {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": ("b1",)},)),
    )
    denied = proposal_ledger(decisions, (summary("a1", 1, [PROPOSAL]),))
    assert denied.status("P1") == "pending"
    ran = proposal_ledger(decisions, (summary("a1", 1, [PROPOSAL]), summary("b1", 2)))
    assert ran.status("P1") == "adopted"
    # A summary of the same ID from another round does not count as this round's run.
    other = proposal_ledger(decisions, (summary("a1", 1, [PROPOSAL]), summary("b1", 3)))
    assert other.status("P1") == "pending"


@pytest.mark.parametrize("bad", [{"b1": 1}, "b1", 7, None])
def test_review_intent_ids_must_be_a_list(bad) -> None:
    """R2 P1-3: a mapping (iterated by its keys), a string or another value is malformed."""
    from base_harness.core_compat import CoreCompatError
    from base_harness.core_compat_wiring import proposal_reviews_of

    with pytest.raises(CoreCompatError, match=r"proposal_reviews\[0\] is malformed"):
        proposal_reviews_of([{"proposal_id": "P1", "verdict": "adopt", "reason": "r",
                              "intent_ids": bad}])
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1"),))
    forged = PlannerDecision(2, PlannerAction.CONTINUE, "go", (task("b1"),), proposal_reviews=(
        {"proposal_id": "P1", "verdict": "adopt", "reason": "r", "intent_ids": bad},))
    worker = ProposingWorker({"a1": [PROPOSAL]})
    result, _ = _engine_run([first, forged], worker)
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert worker.executed == ["a1"]


@pytest.mark.parametrize("body", [
    '{"action": "continue", "summary": "go", "intents": [], "permission_requests": [],'
    ' "permission_intents": {"0": [], "0": []}}',
    '{"action": "continue", "summary": "go", "intents": [], "proposal_reviews":'
    ' [{"proposal_id": "P1", "9137": 1, "9137": 2, "verdict": "reject", "reason": "r"}]}',
])
def test_duplicate_decimal_keys_are_never_echoed(body) -> None:
    """R2 P1-4."""
    with pytest.raises(PlannerError) as caught:
        Planner(ScriptedClient([]), ToolRegistry()).parse_decision(
            CORE, body, ExplorationState(run_id="r1"))
    text = str(caught.value)
    assert "duplicate JSON key (name withheld)" in text
    assert "9137" not in text and "key: 0" not in text


# ============================================================================ H26


def _twin(first_goal: str, second_goal: str, **second: Any) -> dict[str, Any]:
    a = _intent_json("w1", first_goal)
    b = {**_intent_json("w2", second_goal), **second}
    return {"action": "continue", "summary": "go", "intents": [a, b]}


@pytest.mark.parametrize(("first", "second"), [
    ("휴관일 안내이라는 공지를 확인한다", "휴관일  안내라는 공지를 확인한다."),   # H25 call 5
    ("Compare the two notices", "Compare   the two\tnotices."),
    # NFD (decomposed jamo) against NFC text.
    ("공지 확인", __import__("unicodedata").normalize("NFD", "공지 확인")),
])
def test_h26_planner_rejects_same_round_duplicate_work(first, second) -> None:
    state = ExplorationState(run_id="r1")
    with pytest.raises(PlannerError) as caught:
        _parse(CORE, state, _twin(first, second))
    text = str(caught.value)
    assert "duplicate work in this round: intents[0] and intents[1]" in text
    assert "w1" not in text and "w2" not in text
    # Twin: outside core_compat the same decision parses unchanged (default behaviour).
    assert len(_parse(ObjectiveSpec("o"), state, _twin(first, second)).intents) == 2


@pytest.mark.parametrize(("first", "second", "extra"), [
    ("12월 20일 이용자 수 확인", "12월 21일 이용자 수 확인", {}),            # dates kept
    ("Check Login form", "Check login form", {}),                          # case kept
    ("공지가 휴관이라고 한다", "공지가 휴관이 아니라고 한다", {}),              # negation kept
    ("학생이라는 표현 확인", "학생라는 표현 확인", {}),                        # 이 after a final
    ("Check the form", "Check the form", {"target": "http://127.0.0.1:8080/b"}),
    ("Check the form", "Check the form", {"instructions": "Use a POST request"}),
])
def test_h26_keeps_twins_that_differ_in_substance(first, second, extra) -> None:
    parsed = _parse(CORE, ExplorationState(run_id="r1"), _twin(first, second, **extra))
    assert [i.id for i in parsed.intents] == ["w1", "w2"]


def test_h26_engine_refuses_duplicates_from_any_planner_with_zero_workers() -> None:
    dup = PlannerDecision(1, PlannerAction.CONTINUE, "go", (
        task("a1", "Check the login form"), task("a2", "Check  the login form.")))
    worker = ProposingWorker({})
    events: list[Any] = []
    engine = ExplorationEngine(FakePlanner([dup]), worker)
    result = engine.run(
        ObjectiveSpec("offline", core_compat=True,
                      constraints=RunConstraints(max_rounds=3, max_run_seconds=None)),
        on_event=events.append,
    )
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "duplicate work in this round: intents[0] and intents[1]" in result.error
    assert worker.executed == []
    assert result.state.decisions == ()
    assert not [e for e in events if e.event in ("planner_decision", "intent_started")]
    # Default runs are unchanged: both intents run.
    plain_worker = ProposingWorker({})
    plain, _ = _engine_run([dup, PlannerDecision(2, PlannerAction.COMPLETE, "done")],
                           plain_worker, core_compat=False)
    assert plain.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert sorted(plain_worker.executed) == ["a1", "a2"]


def test_h26_replan_keeps_the_proposal_review_on_the_single_intent() -> None:
    worker = ProposingWorker({"a1": [PROPOSAL]})
    adopt = [{"proposal_id": "P1", "verdict": "adopt", "reason": "worth it",
              "intent_ids": ["b1"]}]
    responses = [
        _decision_json("continue", [_intent_json("a1")]),
        _decision_json("continue", [_intent_json("b1", "Test the search form for XSS"),
                                    _intent_json("b2", "Test the search form for XSS.")],
                       reviews=adopt),
        _decision_json("continue", [_intent_json("b1", "Test the search form for XSS")],
                       reviews=adopt),
        _decision_json("complete"),
    ]
    result, model, engine = _core_run(responses, worker)
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED, result.error
    assert worker.executed == ["a1", "b1"]
    retry = model.calls[2][0][-1].content
    assert "duplicate work in this round: intents[0] and intents[1]" in retry
    assert [d.round_index for d in result.state.decisions] == [1, 2, 3]
    assert result.state.decisions[1].proposal_reviews[0]["intent_ids"] == ("b1",)
    assert engine.core_compat_state.proposals.status("P1") == "adopted"
    assert engine.core_compat_state.proposals.bound_intents("P1") == ("b1",)


# ============================================================================ review round 3


@pytest.mark.parametrize("spec", [CORE, ObjectiveSpec("o")], ids=["core_compat", "default"])
@pytest.mark.parametrize("lineage", [False, True], ids=["legacy", "lineage"])
@pytest.mark.parametrize("key", ["9137", "9" * 5000], ids=["decimal", "5000_digits"])
def test_permission_intents_map_keys_are_never_echoed(spec, lineage, key) -> None:
    """R3 P1: a decimal key under permission_intents ("9137": [] fails minItems) is written as
    `<key>` in the schema error path; a canonical request position (< 20) is still shown. A
    key of 5000 digits is masked the same way (no int() conversion that could raise first)."""
    from jsonschema import Draft202012Validator

    from base_harness.planner.iterative import (
        _lineage_schema_error_messages,
        _schema_error_message,
    )

    schema = decision_schema(_registry(), LoopLimits(), None)
    data = {"action": "continue", "summary": "go", "intents": [],
            "permission_intents": {key: [], "1": []}}
    errors = list(Draft202012Validator(schema).iter_errors(data))
    messages = (_lineage_schema_error_messages(errors) if lineage
                else [_schema_error_message(e) for e in errors])
    text = "\n".join(messages)
    assert errors and key not in text
    assert "invalid decision at permission_intents.<key>: min_items" in messages
    assert "invalid decision at permission_intents.1: min_items" in messages
    # Through a real planner + engine run in the same context mode: neither the MODEL_ERROR
    # event nor the retry prompt has it.
    body = json.dumps(data)
    events: list[Any] = []
    model = ScriptedClient([_text(body), _decision_json("complete")])
    planner = Planner(model, _registry(), snapshot=load_snapshot())
    engine = ExplorationEngine(
        planner, ProposingWorker({}), assurance_policy=AssurancePolicy(),
        **({"lineage_host": fx.FakeLineageHost(),
            "document_reader": lambda _id, _digest: "doc text"} if lineage else {}),
    )
    result = engine.run(ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(
            max_rounds=2, max_run_seconds=None,
            context_mode=CONTEXT_MODE_INTENT_LINEAGE if lineage else CONTEXT_MODE_LEGACY,
        ),
        core_compat=spec.core_compat,
    ), on_event=events.append, **({"run_id": fx.RUN_ID} if lineage else {}))
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED, result.error
    assert lineage_mode_of(result) is lineage
    assert [e for e in events if e.event == "model_error"]
    assert key not in json.dumps([to_jsonable(e) for e in events], default=str)
    assert key not in model.calls[1][0][-1].content


def lineage_mode_of(result: Any) -> bool:
    return result.objective.constraints.context_mode == CONTEXT_MODE_INTENT_LINEAGE
