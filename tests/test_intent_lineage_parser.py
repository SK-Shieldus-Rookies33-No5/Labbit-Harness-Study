"""Wave 3 enabling commit: the `context_mode` branch of both input parsers (RFC v6 section 8).

Row INT-2 of section 10. Contract owners: `run_plan.py` (experiment JSON `budgets.context_mode`
and `ExperimentConfig.to_dict`) and `server/api.py` (HTTP `constraints`). Accepted values are
exactly the enum strings `"legacy"`, `"intent_lineage"` and (Iter53) `"pi_compaction"`
(`type(v) is str and v in CONTEXT_MODES`); anything else is rejected with a fixed message that
never echoes the value. A default plan omits the key on export, so existing serializations are
unchanged; a lineage (or pi_compaction) plan exports it and round-trips. Expected values are
written here from section 8.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness import run_plan
from base_harness.errors import EngineError
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.server import LocalRunServer, api
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_LEGACY,
    CONTEXT_MODES,
    RunConstraints,
    to_jsonable,
)

LINEAGE = CONTEXT_MODE_INTENT_LINEAGE
SENTINEL = "modeSENTINEL4471"
MESSAGE = "context_mode must be one of legacy, intent_lineage, pi_compaction"
INVALID = (None, 0, 1, 1.5, True, False, "unknown", SENTINEL, "", "LEGACY", " legacy",
           "intent_lineage\n", ["legacy"], {"mode": "legacy"})
PLAN = {
    "schema_version": "experiment-1", "name": "parser", "objective": "Audit {base_url}/",
    "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
    "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
    "provider_file": "prov/p.json", "output": {"dir": "out"},
}


def test_the_enum_is_the_two_modes_of_section_8():
    # Iter53 added the opt-in pi_compaction baseline after the two modes of section 8.
    assert CONTEXT_MODES == (CONTEXT_MODE_LEGACY, LINEAGE, "pi_compaction") == (
        "legacy", "intent_lineage", "pi_compaction")


# --------------------------------------------------------------------------- HTTP constraints


@pytest.mark.parametrize("value", CONTEXT_MODES)
def test_http_constraints_accept_each_mode(value):
    parsed = api._parse_constraints({"context_mode": value, "max_rounds": 2})
    assert parsed.context_mode == value and parsed.max_rounds == 2
    serialized = to_jsonable(parsed)
    # The default is omitted from serialized constraints; the opt-in value is published.
    assert serialized.get("context_mode") == (None if value == CONTEXT_MODE_LEGACY else value)


def test_http_constraints_default_is_legacy_and_unchanged():
    assert api._parse_constraints(None) == RunConstraints()
    assert api._parse_constraints({}) == RunConstraints()
    assert "context_mode" not in to_jsonable(api._parse_constraints({}))


@pytest.mark.parametrize("value", INVALID, ids=repr)
def test_http_constraints_reject_other_values_without_echo(value):
    with pytest.raises(api._HttpApiError) as caught:
        api._parse_constraints({"context_mode": value})
    error = caught.value
    assert (error.status, error.code, str(error)) == (400, "invalid_constraints", MESSAGE)
    assert SENTINEL not in str(error)


def test_http_start_run_carries_the_mode_in_both_request_forms():
    for payload in (
        {"objective": "o", "constraints": {"context_mode": LINEAGE}},
        {"spec": {"objective": "o", "constraints": {"context_mode": LINEAGE}}},
    ):
        spec, _run_id, _background = api._parse_start_run(payload)
        assert spec.constraints.context_mode == LINEAGE
    spec, _, _ = api._parse_start_run({"objective": "o"})
    assert spec.constraints.context_mode == CONTEXT_MODE_LEGACY


class _CapturingManager:
    """Records the spec the server would start; starting itself is refused."""

    def __init__(self) -> None:
        self.specs: list[Any] = []

    def start_run(self, spec, *, run_id=None, out_dir=None, background=False):
        self.specs.append(spec)
        raise EngineError("start refused by the test manager")

    def shutdown(self, *, wait=True):
        return None

    def _unused(self, *args, **kwargs):
        raise AssertionError("not used")

    list_runs = get_snapshot = cancel_run = get_events = get_state = _unused
    get_result = get_artifacts = search_traffic = update_report = _unused
    revalidate_run = export_run = _unused


def test_http_server_round_trip_accepts_the_mode_and_rejects_without_echo():
    manager = _CapturingManager()
    with (
        LocalRunServer(manager) as server,  # type: ignore[arg-type]
        httpx.Client(base_url=server.url, trust_env=False, timeout=5.0) as client,
    ):
        client.post("/runs", json={"objective": "o", "constraints": {"context_mode": LINEAGE}})
        assert [spec.constraints.context_mode for spec in manager.specs] == [LINEAGE]
        bad = client.post(
            "/runs", json={"objective": "o", "constraints": {"context_mode": SENTINEL}})
        assert bad.status_code == 400
        error = bad.json()["error"]
        assert error["code"] == "invalid_constraints" and error["message"] == MESSAGE
        assert SENTINEL not in bad.text
        assert len(manager.specs) == 1   # the rejected request started nothing


# --------------------------------------------------------------------------- run plan JSON


def _write(tmp_path: Path, name: str, data: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


def test_run_plan_default_omits_the_key_and_round_trips(tmp_path):
    cfg = load_experiment(_write(tmp_path, "default.json", PLAN))
    assert cfg.constraints.context_mode == CONTEXT_MODE_LEGACY
    doc = cfg.to_dict()
    assert "context_mode" not in doc["budgets"]
    assert load_experiment(_write(tmp_path, "export.json", doc)).to_dict() == doc


@pytest.mark.parametrize("value", CONTEXT_MODES)
def test_run_plan_accepts_each_mode_and_round_trips(tmp_path, value):
    data = copy.deepcopy(PLAN)
    data["budgets"]["context_mode"] = value
    cfg = load_experiment(_write(tmp_path, "mode.json", data))
    assert cfg.constraints.context_mode == value
    doc = cfg.to_dict()
    if value != CONTEXT_MODE_LEGACY:
        assert doc["budgets"]["context_mode"] == value
    else:
        # An explicit legacy value exports exactly like a plan that never named the key.
        assert "context_mode" not in doc["budgets"]
        assert doc == load_experiment(_write(tmp_path, "plain.json", PLAN)).to_dict()
    again = load_experiment(_write(tmp_path, "export.json", doc))
    assert again.constraints.context_mode == value and again.to_dict() == doc


@pytest.mark.parametrize("value", INVALID, ids=repr)
def test_run_plan_rejects_other_values_without_echo(tmp_path, value):
    data = copy.deepcopy(PLAN)
    data["budgets"]["context_mode"] = value
    path = _write(tmp_path, "bad.json", data)
    with pytest.raises(ExperimentError) as caught:
        load_experiment(path)
    assert str(caught.value) == f"{path}: $.budgets.context_mode: must be one of legacy, intent_lineage, pi_compaction"  # noqa: E501
    assert SENTINEL not in str(caught.value)


def test_run_plan_still_rejects_other_unknown_budget_keys(tmp_path):
    data = copy.deepcopy(PLAN)
    data["budgets"]["zz_unknown_key"] = "legacy"
    with pytest.raises(ExperimentError, match="unknown field"):
        load_experiment(_write(tmp_path, "unknown.json", data))


# ------------------------------------------------------------------------ run-plan --context-mode
# The CLI flag replaces `budgets.context_mode` before validation, like `--llm-admission`; when it
# is omitted the JSON value (or the legacy default) stands. `check` prints the effective mode.


def _check(capsys, path: Path, *flag: str) -> dict[str, Any]:
    assert run_plan.main(["check", str(path), *flag]) == 0
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("declared", [None, "legacy", LINEAGE])
def test_cli_context_mode_overrides_the_json_value(tmp_path, capsys, declared):
    data = copy.deepcopy(PLAN)
    if declared is not None:
        data["budgets"]["context_mode"] = declared
    path = _write(tmp_path, "plan.json", data)
    # Omitted: the JSON value (or the default) is what `check` reports and `load` returns.
    effective = _check(capsys, path)
    assert effective["budgets"].get("context_mode") == (LINEAGE if declared == LINEAGE else None)
    # Each flag value wins over whatever the file declares.
    assert _check(capsys, path, "--context-mode", LINEAGE)["budgets"]["context_mode"] == LINEAGE
    assert "context_mode" not in _check(capsys, path, "--context-mode", "legacy")["budgets"]
    for value in CONTEXT_MODES:
        cfg = load_experiment(path, context_mode=value)
        assert cfg.constraints.context_mode == value
    assert load_experiment(path).constraints.context_mode == (declared or CONTEXT_MODE_LEGACY)


def test_cli_context_mode_is_offered_by_check_and_run():
    parser = run_plan.build_parser()
    for command in ("check", "run"):
        args = parser.parse_args([command, "plan.json", "--context-mode", LINEAGE])
        assert args.context_mode == LINEAGE
        assert parser.parse_args([command, "plan.json"]).context_mode is None


@pytest.mark.parametrize("value", ["unknown", "LEGACY", ""])
def test_cli_context_mode_rejects_other_values_before_reading_the_plan(tmp_path, capsys, value):
    path = _write(tmp_path, "plan.json", PLAN)
    with pytest.raises(SystemExit) as caught:
        run_plan.main(["check", str(path), "--context-mode", value])
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("value", INVALID, ids=repr)
def test_programmatic_override_rejects_other_values_without_echo(tmp_path, value):
    path = _write(tmp_path, "plan.json", PLAN)
    if value is None:
        # None means "no override": the JSON value stands.
        assert load_experiment(path, context_mode=value).constraints.context_mode == "legacy"
        return
    with pytest.raises(ExperimentError) as caught:
        load_experiment(path, context_mode=value)
    assert str(caught.value) == (
        f"{path}: --context-mode: must be one of legacy, intent_lineage, pi_compaction")
    assert SENTINEL not in str(caught.value)


def test_cli_override_replaces_an_invalid_json_value_like_llm_admission(tmp_path, capsys):
    data = copy.deepcopy(PLAN)
    data["budgets"]["context_mode"] = SENTINEL
    path = _write(tmp_path, "plan.json", data)
    # Without the flag the file is refused (exit 2, fixed message, no echo) ...
    assert run_plan.main(["check", str(path)]) == run_plan.CONFIG_ERROR_EXIT
    captured = capsys.readouterr()
    assert captured.out == "" and "$.budgets.context_mode" in captured.err
    assert SENTINEL not in captured.err
    # ... and the flag replaces the JSON value before validation, as --llm-admission does.
    assert _check(capsys, path, "--context-mode", LINEAGE)["budgets"]["context_mode"] == LINEAGE


# =========================================================================== Iteration 1 slice D
# Planner messaging and the all-id_excluded circuit breaker (design 2.4, 4.2; rows P1-6 and
# P0-11). Contract owners: planner/iterative.py (`_lineage_id_errors` texts),
# planner/planning.py (decision attempt loop) and engine/runtime.py (planner-error accounting).
# The hint texts are the fixed strings of design 2.4 and 4.2, written out here.

from dataclasses import replace  # noqa: E402

import lineage_fakes as fx  # noqa: E402
from test_planner import text, unrestricted_general_snapshot  # noqa: E402

from base_harness.audit import MemoryEventLog  # noqa: E402
from base_harness.engine import ExplorationEngine  # noqa: E402
from base_harness.engine.runtime import _recoverable_planner_error  # noqa: E402
from base_harness.errors import ModelError, PlannerError  # noqa: E402
from base_harness.intent_context import LineageFault, SnapshotFault  # noqa: E402
from base_harness.model import ScriptedClient  # noqa: E402
from base_harness.planner import Planner  # noqa: E402
from base_harness.tools import ToolRegistry  # noqa: E402
from base_harness.types import (  # noqa: E402
    EngineEventType,
    EngineStopReason,
    EventType,
    IntentExecutionSummary,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolSpec,
    WorkerExecutionArtifact,
)

ID_EXCLUDED_HINT = (
    "the ID contains a reserved token (an account alias, an auth context name, a ctx-N handle, "
    "or a credential value); choose a different descriptive ID"
)
NOT_CLEAN_HINT = (
    "that intent's card has vis not_clean; drop the ref or reference an intent whose vis is "
    "shareable"
)
EXCLUSION_FAULT = "intent lineage context unavailable: exclusion"
LSPEC = ObjectiveSpec(
    fx.SPEC.objective, scope=fx.SPEC.scope, required_work=fx.SPEC.required_work,
    constraints=RunConstraints(context_mode=LINEAGE),
)
CTX = "SENTgctx"  # a registered auth context ID: any own ID containing it is id_excluded
EXCLUDED_A = f"a_{CTX}_b"
EXCLUDED_B = f"c_{CTX}_d"


def _registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register_all([
        ToolSpec(name, name, {"type": "object"}, lambda args, ctx: "ok")
        for name in ("read", "http_request")
    ])
    return registry


def _planner(responses=()):
    model = ScriptedClient(list(responses))
    planner = Planner(
        model, _registry(), snapshot=unrestricted_general_snapshot(),
        payload_builder=fx.FakePayloadBuilder(), lineage_prompt_names={},
        lineage_card_overrides={},
    )
    return planner, model


def _intent(identifier: str, **changes: Any) -> dict[str, Any]:
    item = {
        "id": identifier, "profile_id": "general", "intent": "Inspect the item",
        "task": "Do the item", "instructions": "Specialist steps", "max_steps": 3,
        "max_tool_calls": 2,
    }
    item.update(changes)
    return item


def _decision_text(*intents: dict[str, Any]) -> str:
    return json.dumps({
        "action": "continue", "summary": "next round", "intents": list(intents),
        "permission_requests": [], "permission_intents": {},
    })


def _round6(host=None, records=None):
    x, h, *_ = fx.issue(records or fx.round6_records(), for_round=6, host=host)
    return x, h


def _validation_events(log: MemoryEventLog) -> list[dict[str, Any]]:
    return [
        e["data"] for e in log.of_type(EventType.MODEL_ERROR)
        if e["data"].get("phase") == "planner_decision_validation"
    ]


# --------------------------------------------------------------------------- P1-6


def test_p1_6_id_excluded_text_carries_the_static_hint_once_and_never_the_id():
    host = fx.FakeLineageHost(context_ids={CTX})
    x, h = _round6(host)
    planner, _ = _planner()
    payload = _decision_text(_intent(EXCLUDED_A), _intent(EXCLUDED_B), _intent("ok_plain"))
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LSPEC, payload, fx.state_round6(), intent_context=x,
                               lineage_handoff=h)
    message = str(caught.value)
    assert message == (
        f"2 decision errors: (1) intents[0]: id_excluded: {ID_EXCLUDED_HINT}; "
        "(2) intents[1]: id_excluded"
    )
    assert CTX not in message and "SENT" not in message
    # Paired allow case: the same decision without the reserved token validates.
    ok = planner.parse_decision(
        LSPEC, _decision_text(_intent("a_plain_b"), _intent("ok_plain")), fx.state_round6(),
        intent_context=x, lineage_handoff=h)
    assert [item.id for item in ok.intents] == ["a_plain_b", "ok_plain"]


def test_p1_6_producer_not_clean_text_carries_the_static_hint_and_never_the_id():
    unclean = fx.synthetic_record(4, 0, stop=StopReason.MAX_STEPS, intent_id="SENTq_unclean")
    recon, params, export = fx.round6_records()
    assert unclean.visibility.value == "not_clean"
    x, h = _round6(records=(recon, unclean, params, export))
    base = fx.state_round6()
    r3_summary, r5_summary = base.summaries
    unclean_summary = IntentExecutionSummary(
        "SENTq_unclean", unclean.worker_run_id, 4, "work", fx.ORIGIN + "/api/r4/e0",
        StopReason.MAX_STEPS, "done", 1, 1,
    )
    state = replace(base, summaries=(r3_summary, unclean_summary, r5_summary))
    planner, _ = _planner()
    payload = _decision_text(
        _intent("c_new", prior_intent_refs=["SENTq_unclean", "zz_unknown"]),
        _intent("d_new", prior_intent_refs=["SENTq_unclean"]),
    )
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LSPEC, payload, state, intent_context=x,
                               lineage_handoff=h)
    message = str(caught.value)
    # One sentence per distinct code present, once per message; no hint for codes without one.
    assert message == (
        "2 decision errors: (1) prior_intent_refs rejected for intents[0]: "
        f"ref[0]:producer_not_clean, ref[1]:unknown. {NOT_CLEAN_HINT}; "
        "(2) prior_intent_refs rejected for intents[1]: ref[0]:producer_not_clean"
    )
    assert "SENT" not in message and "unclean" not in message
    # Paired allow case: a ref to a shareable card is carried.
    ok = planner.parse_decision(
        LSPEC, _decision_text(_intent("c_new", prior_intent_refs=["r3_recon_notices"])),
        state, intent_context=x, lineage_handoff=h)
    assert ok.intents[0].prior_intent_refs == ("r3_recon_notices",)


def test_p1_6_the_retry_message_carries_the_hint_without_the_id():
    host = fx.FakeLineageHost(context_ids={CTX})
    x, h = _round6(host)
    planner, model = _planner([
        text(_decision_text(_intent(EXCLUDED_A), _intent("ok_plain"))),
        text(_decision_text(_intent("a_plain_b"), _intent("ok_plain"))),
    ])
    decision = planner.decide(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert [item.id for item in decision.intents] == ["a_plain_b", "ok_plain"]
    retry = model.calls[1][0][-1].content
    assert retry.startswith(
        f"The previous planner decision was rejected: intents[0]: id_excluded: {ID_EXCLUDED_HINT}. "
    )
    assert CTX not in retry


# --------------------------------------------------------------------------- P0-11 (planner)


def test_p0_11_every_id_excluded_twice_raises_the_host_exclusion_fault():
    host = fx.FakeLineageHost(context_ids={CTX})
    x, h = _round6(host)
    bad = text(_decision_text(_intent(EXCLUDED_A), _intent(EXCLUDED_B)))
    log = MemoryEventLog()
    planner, model = _planner([bad, bad, bad])
    with pytest.raises(PlannerError) as caught:
        planner.decide(LSPEC, fx.state_round6(), event_sink=log, intent_context=x,
                       lineage_handoff=h)
    assert str(caught.value) == EXCLUSION_FAULT
    assert isinstance(caught.value.__cause__, LineageFault)
    assert caught.value.__cause__.fault is SnapshotFault.EXCLUSION
    # Two attempts, not three: the breaker stops before the third model call.
    assert len(model.calls) == 2
    assert [e["retrying"] for e in _validation_events(log)] == [True, False]
    assert not [e for e in log.of_type(EventType.GUARD)
                if e["data"].get("kind") == "planner_intents_salvaged"]
    assert CTX not in json.dumps([e["error"] for e in _validation_events(log)])


def test_p0_11_one_excluded_and_one_good_id_retries_normally_and_salvages():
    host = fx.FakeLineageHost(context_ids={CTX})
    x, h = _round6(host)
    bad = text(_decision_text(_intent(EXCLUDED_A), _intent("ok_companion")))
    log = MemoryEventLog()
    planner, model = _planner([bad, bad, bad, bad])
    decision = planner.decide(LSPEC, fx.state_round6(), event_sink=log, intent_context=x,
                              lineage_handoff=h)
    assert len(model.calls) == 4
    assert [e["retrying"] for e in _validation_events(log)] == [True, True, True, False]
    assert [item.id for item in decision.intents] == ["ok_companion"]


def test_p0_11_the_streak_must_be_consecutive():
    host = fx.FakeLineageHost(context_ids={CTX})
    x, h = _round6(host)
    excluded = text(_decision_text(_intent(EXCLUDED_A)))
    planner, model = _planner([excluded, text("not json"), excluded, text("not json")])
    with pytest.raises(PlannerError) as caught:
        planner.decide(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert len(model.calls) == 4
    assert str(caught.value) != EXCLUSION_FAULT
    assert not isinstance(caught.value.__cause__, LineageFault)


def test_p0_11_legacy_mode_never_trips_the_breaker():
    legacy = ObjectiveSpec(fx.SPEC.objective, scope=fx.SPEC.scope,
                           required_work=fx.SPEC.required_work)
    reused = text(_decision_text(_intent("r3_recon_notices")))
    planner, model = _planner([reused, reused, reused, reused])
    with pytest.raises(PlannerError) as caught:
        planner.decide(legacy, fx.state_round6())
    assert len(model.calls) == 4
    assert "intent lineage" not in str(caught.value)


# --------------------------------------------------------------------------- P0-11 (engine)


class _Worker:
    def __init__(self) -> None:
        self.started: list[str] = []

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        self.started.append(intent.id)
        worker = f"w-{intent.id}"
        summary = IntentExecutionSummary(
            intent.id, worker, round_index, intent.intent, intent.target, StopReason.COMPLETED,
            f"done {intent.id}", 1, 0, progressed=True,
        )
        result = RunResult(worker, intent.task, StopReason.COMPLETED, f"done {intent.id}", (),
                           1, 0, "t0", "t1")
        return WorkerExecutionArtifact(intent.id, worker, result, "", "", summary=summary)


def _engine_run(host, responses):
    planner, model = _planner(responses)
    worker = _Worker()
    events: list[Any] = []
    spec = ObjectiveSpec(
        "Goal", scope=fx.SPEC.scope,
        constraints=RunConstraints(
            max_rounds=1, max_total_steps=80, max_total_intents=30, max_total_tool_calls=80,
            max_intents_per_round=8, max_run_seconds=None, context_mode=LINEAGE,
            max_consecutive_planner_errors=3,
        ),
    )
    result = ExplorationEngine(planner, worker, lineage_host=host).run(
        spec, run_id=fx.RUN_ID, on_event=events.append)
    return result, events, model, worker


def test_p0_11_engine_ends_with_the_host_exclusion_fault_not_a_planner_retry_loop():
    host = fx.FakeLineageHost(context_ids={CTX})
    bad = text(_decision_text(_intent(EXCLUDED_A), _intent(EXCLUDED_B)))
    result, events, model, worker = _engine_run(host, [bad] * 9)
    assert result.status is RunLifecycleStatus.FAILED
    # The host-attributed lineage fault text, as every other lineage fault of the engine;
    # the stop-reason enum has no lineage value yet (EngineStopReason is outside this slice).
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert result.error == EXCLUSION_FAULT
    assert len(model.calls) == 2  # no engine recovery attempt re-runs the round
    assert not [e for e in events if e.event == EngineEventType.PLANNER_ROUND_RETRY.value]
    assert worker.started == []
    assert CTX not in json.dumps([getattr(e, "data", None) for e in events], default=str)


def test_p0_11_engine_mixed_decision_retries_as_a_validation_error_and_runs_the_good_id():
    host = fx.FakeLineageHost(context_ids={CTX})
    bad = text(_decision_text(_intent(EXCLUDED_A), _intent("ok_companion")))
    result, _events, model, worker = _engine_run(host, [bad, bad, bad])
    assert len(model.calls) >= 3
    assert worker.started == ["ok_companion"]
    assert result.error != EXCLUSION_FAULT


def test_p0_11_a_lineage_fault_is_never_a_recoverable_planner_error():
    fault = LineageFault(SnapshotFault.EXCLUSION)
    fault.__cause__ = ModelError("HTTP 502 Bad Gateway", retryable=True)
    wrapped = PlannerError(EXCLUSION_FAULT)
    wrapped.__cause__ = fault
    assert _recoverable_planner_error(wrapped) is False
    # Paired allow case: the same retryable model error without the fault is recoverable.
    transient = PlannerError("planning model failed")
    transient.__cause__ = ModelError("HTTP 502 Bad Gateway", retryable=True)
    assert _recoverable_planner_error(transient) is True
