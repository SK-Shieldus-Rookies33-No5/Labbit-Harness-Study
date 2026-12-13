"""Iter49 Track B: the run requirement catalog `U1..Un` and its closure tracker.

Contract owner: `base_harness.requirements` (catalog, closure validation, replay), wired through
`planner/iterative.py` (schema, decision validation, payload), `planner/lineage_payload.py`
(prefix/suffix placement), `run_checkpoint` (stored decisions) and the experiment-1 loader.

What a user observes when it breaks: a planner can declare the run complete while a declared
requirement is still open, close a requirement with a report that never ran or never touched
it, or a resumed run forgets which requirements were closed. A run that declares no
requirements must see none of it: its payloads and stored bytes stay as before.

Expected values are written out from the brief (`U<n>` IDs, statuses, limits, error texts) or
from hand-built inputs; none is derived from the code under test.
"""

from __future__ import annotations

import copy
import json
import sqlite3
from typing import Any

import lineage_fakes as fx
import pytest
from test_experiment import BASE, write
from test_planner_conditional_guidance import _registry

from base_harness import run_checkpoint
from base_harness.config import LoopLimits
from base_harness.intent_context import POLICY_1
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.planner.iterative import (
    build_decision_messages,
    compute_budgets,
    decision_schema,
    decision_to_json,
)
from base_harness.planner.lineage_payload import LineagePayloadBuilder
from base_harness.protocols import (
    LedgerProjector,
    LineageBundle,
    LineageOps,
    PayloadBuilder,
    RequirementTracker,
)
from base_harness.requirements import (
    CatalogRequirementTracker,
    NoopRequirementTracker,
    Requirement,
    RequirementError,
    requirement_tracker,
)
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.tools import ToolRegistry
from base_harness.types import (
    ExplorationState,
    IncompleteWork,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    StopReason,
)

REQS = ("Test login for SQLi", "Check BOLA on /api/accounts", "Review CSP headers")


# --------------------------------------------------------------------------- helpers


def task(intent_id: str, *requirement_ids: str) -> IntentTask:
    return IntentTask(
        id=intent_id, intent="work", task="work", instructions="do", tools=(),
        max_steps=3, max_tool_calls=2, requirement_ids=tuple(requirement_ids),
    )


def closure(rid: str, *reports: str, status: str = "satisfied",
            reason: str = "verified by report") -> dict[str, Any]:
    return {"id": rid, "status": status, "reports": tuple(reports), "reason": reason}


def decision(action: str, *intents: IntentTask, closures=(), round_index: int = 1,
             ) -> PlannerDecision:
    return PlannerDecision(
        round_index=round_index, action=PlannerAction(action), summary=f"{action}",
        intents=tuple(intents), requirement_closures=tuple(closures),
        proposed_outcome=None if action == "continue" else "achieved",
    )


def tracker() -> CatalogRequirementTracker:
    return CatalogRequirementTracker(REQS)


# --------------------------------------------------------------------------- registration


def test_registration_issues_u_ids_in_order_and_once() -> None:
    t = CatalogRequirementTracker()
    assert not t.active
    issued = t.register_requirements([" Test login for SQLi ", "Check BOLA on /api/accounts"])
    assert issued == (
        Requirement("U1", "Test login for SQLi"), Requirement("U2", "Check BOLA on /api/accounts"),
    )
    assert t.catalog() == issued and t.active
    with pytest.raises(RequirementError, match="issued once"):
        t.register_requirements(["another"])
    assert t.static_payload_view() == [
        {"id": "U1", "text": "Test login for SQLi"},
        {"id": "U2", "text": "Check BOLA on /api/accounts"},
    ]
    assert t.progress_payload_view() == {
        "U1": {"status": "open", "closure": None}, "U2": {"status": "open", "closure": None},
    }


@pytest.mark.parametrize("bad", [
    ["a", "a"],                 # duplicate
    ["a", " a "],               # duplicate after stripping
    ["a", ""],                  # empty
    ["a", "   "],               # blank
    ["x" * 8001],               # oversized
    [f"r{i}" for i in range(257)],  # too many
    ["a", 3],                   # not a string
    "abc",                      # not a sequence of strings
])
def test_registration_rejects_invalid_catalogs(bad: Any) -> None:
    with pytest.raises(RequirementError):
        CatalogRequirementTracker().register_requirements(bad)
    with pytest.raises(ValueError):
        ObjectiveSpec("o", requirements=bad)


def test_registration_limits_are_inclusive() -> None:
    t = CatalogRequirementTracker(["x" * 8000, *(f"r{i}" for i in range(255))])
    assert len(t.catalog()) == 256 and t.catalog()[-1].id == "U256"


def test_noop_tracker_is_default_and_inert() -> None:
    noop = requirement_tracker(())
    assert isinstance(noop, NoopRequirementTracker) and not noop.active
    assert noop.register_requirements(()) == () and noop.catalog() == () and noop.state() == ()
    complete = decision("complete")
    assert noop.validate_decision(complete, completed_intent_ids={}) == []
    noop.apply_decision(complete)
    noop.restore_from_decisions([complete])
    assert noop.static_payload_view() == [] and noop.progress_payload_view() == {}
    with pytest.raises(RequirementError):
        noop.register_requirements(["a"])
    assert isinstance(requirement_tracker(REQS), CatalogRequirementTracker)


# --------------------------------------------------------------------------- valid closures


@pytest.mark.parametrize("status", ["satisfied", "final_review", "not_applicable"])
def test_each_terminal_status_closes_with_a_completed_linked_report(status: str) -> None:
    t = tracker()
    d = decision("continue", task("i9", "U2"),
                 closures=[closure("U1", "i1", status=status, reason="  why  ")])
    assert t.validate_decision(d, completed_intent_ids={"i1": ("U1",)}) == []
    t.apply_decision(d)
    assert t.state()[0] == {
        "id": "U1", "text": REQS[0], "status": status,
        "closure": {"reports": ["i1"], "reason": "  why  "},
    }
    assert [row["status"] for row in t.state()[1:]] == ["open", "open"]


def test_complete_is_accepted_once_every_requirement_is_closed() -> None:
    t = tracker()
    t.apply_decision(decision("continue", task("i4", "U3"), closures=[closure("U1", "i1")]))
    final = decision("complete", closures=[
        closure("U2", "i2", "i3", status="final_review"),
        closure("U3", "i4", status="not_applicable", reason="no CSP surface"),
    ])
    completed = {"i1": ("U1",), "i2": ("U2",), "i3": ("U2", "U3"), "i4": ("U3",)}
    assert t.validate_decision(final, completed_intent_ids=completed) == []


def test_abort_may_stop_with_open_requirements_but_closures_are_still_checked() -> None:
    t = tracker()
    assert t.validate_decision(decision("abort"), completed_intent_ids={}) == []
    bad = decision("abort", closures=[closure("U1", "ghost")])
    errors = t.validate_decision(bad, completed_intent_ids={})
    assert errors and "completed intents linked to U1" in errors[0]


# --------------------------------------------------------------------------- negative twins


def test_premature_complete_names_every_unmet_requirement() -> None:
    t = tracker()
    final = decision("complete", closures=[closure("U1", "i1")])
    errors = t.validate_decision(final, completed_intent_ids={"i1": ("U1",)})
    assert errors == ["unmet requirements: U2, U3"]
    # Twin: the same decision closing everything is accepted (not an always-reject).
    full = decision("complete", closures=[closure("U1", "i1"), closure("U2", "i1"),
                                          closure("U3", "i1")])
    assert t.validate_decision(full, completed_intent_ids={"i1": ("U1", "U2", "U3")}) == []


@pytest.mark.parametrize(("completed", "blocked", "needle"), [
    ({"i1": ("U2",)}, {}, "completed intents linked to U1"),      # report not linked to U1
    ({}, {}, "completed intents linked to U1"),                     # report not completed
    ({"i1": ("U1",)}, {"i7": ("U1",)}, "U1 has blocked linked work"),  # U1 blocked
])
def test_closure_needs_a_completed_linked_unblocked_report(completed, blocked, needle) -> None:
    d = decision("continue", task("i9", "U2"), closures=[closure("U1", "i1")])
    errors = tracker().validate_decision(
        d, completed_intent_ids=completed, blocked_intent_ids=blocked,
    )
    assert len(errors) == 1 and needle in errors[0]


@pytest.mark.parametrize("item", [
    {"id": "U1", "status": "done", "reports": ("i1",), "reason": "r"},
    {"id": "U1", "status": "satisfied", "reports": (), "reason": "r"},
    {"id": "U1", "status": "satisfied", "reports": ("i1",), "reason": "  "},
    {"id": "U1", "status": "satisfied", "reports": ("i1",), "reason": "x" * 601},
    {"id": "U1", "status": "satisfied", "reports": ("i1", "i1"), "reason": "r"},
    {"id": "U1", "status": "satisfied", "reports": ("i1",)},
    {"id": "U1", "status": "satisfied", "reports": ("i1",), "reason": "r", "extra": 1},
    {"id": "U9", "status": "satisfied", "reports": ("i1",), "reason": "r"},
])
def test_malformed_closures_are_rejected(item) -> None:
    d = decision("abort", closures=[item])
    assert tracker().validate_decision(d, completed_intent_ids={"i1": ("U1",)})


def test_duplicate_or_repeated_closure_is_rejected() -> None:
    t = tracker()
    completed = {"i1": ("U1",)}
    twice = decision("abort", closures=[closure("U1", "i1"), closure("U1", "i1")])
    assert any("closes U1 twice" in e for e in t.validate_decision(
        twice, completed_intent_ids=completed))
    t.apply_decision(decision("abort", closures=[closure("U1", "i1")]))
    again = decision("abort", closures=[closure("U1", "i1")])
    assert any("U1 is already closed" in e for e in t.validate_decision(
        again, completed_intent_ids=completed))
    with pytest.raises(RequirementError):
        t.apply_decision(again)  # a history that re-closes U1 does not replay
    assert t.state()[0]["status"] == "satisfied"  # monotonic: still closed, unchanged


def test_intents_must_name_known_open_requirements() -> None:
    t = tracker()
    t.apply_decision(decision("continue", task("i0", "U3"), closures=[closure("U1", "i1")]))
    cases = {
        "missing": (task("a"), "needs requirement_ids"),
        "unknown": (task("b", "U9"), "names unknown requirements"),
        "closed": (task("c", "U1"), "names closed requirements: U1"),
        "duplicate": (task("d", "U2", "U2"), "repeats a requirement ID"),
    }
    for name, (item, needle) in cases.items():
        errors = t.validate_decision(decision("continue", item), completed_intent_ids={})
        assert any(needle in e for e in errors), name
    # Closing U2 in the same decision closes it for that decision's intents too.
    same = decision("continue", task("e", "U2"), closures=[closure("U2", "i2")])
    errors = t.validate_decision(same, completed_intent_ids={"i2": ("U2",)})
    assert errors == ["intents[0] names closed requirements: U2"]
    # Twin: an intent on the still-open U2 is accepted.
    assert t.validate_decision(decision("continue", task("f", "U2", "U3")),
                               completed_intent_ids={}) == []


def test_inactive_catalog_refuses_requirement_fields() -> None:
    t = CatalogRequirementTracker()
    assert t.validate_decision(decision("continue", task("a")), completed_intent_ids={}) == []
    assert t.validate_decision(decision("continue", task("a", "U1")),
                               completed_intent_ids={}) == ["this run declares no requirements"]


# --------------------------------------------------------------------------- persistence


def _history() -> list[PlannerDecision]:
    return [
        decision("continue", task("i1", "U1"), task("i2", "U2", "U3"), round_index=1),
        decision("continue", task("i3", "U3"), round_index=2,
                 closures=[closure("U1", "i1"), closure("U2", "i2", status="final_review")]),
        decision("complete", round_index=3, closures=[
            closure("U3", "i2", "i3", status="not_applicable", reason="no CSP surface"),
        ]),
    ]


def test_sqlite_round_trip_restores_identical_state(tmp_path) -> None:
    history = _history()
    live = tracker()
    for item in history:
        live.apply_decision(item)
    path = tmp_path / "decisions.sqlite3"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE decisions (seq INTEGER PRIMARY KEY, body TEXT NOT NULL)")
    for seq, item in enumerate(history):
        body = run_checkpoint.encode(item, "A", [])
        db.execute("INSERT INTO decisions VALUES (?, ?)",
                   (seq, run_checkpoint.canonical(body).decode()))
    db.commit()
    db.close()

    reopened = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    rows = reopened.execute("SELECT body FROM decisions ORDER BY seq").fetchall()
    reopened.close()
    restored_decisions = [run_checkpoint.decode(json.loads(body)) for (body,) in rows]
    assert restored_decisions == history
    restored = tracker()
    restored.restore_from_decisions(restored_decisions)
    assert restored.state() == live.state()
    assert [row["status"] for row in restored.state()] == [
        "satisfied", "final_review", "not_applicable",
    ]
    assert restored.progress_payload_view() == live.progress_payload_view()


def test_stored_bytes_of_a_run_without_requirements_are_unchanged() -> None:
    legacy = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("w1"),))
    body = run_checkpoint.encode(legacy, "A", [])
    decision_fields = body["c"][1]
    task_fields = decision_fields["intents"]["t"][0]["c"][1]
    assert "requirement_closures" not in decision_fields
    assert "requirement_ids" not in task_fields
    # A body written before the fields existed decodes to their defaults.
    assert run_checkpoint.decode(body) == legacy
    # Twin: a set field is stored and round-trips.
    linked = decision("continue", task("w1", "U1"), closures=[closure("U1", "w0")])
    stored = run_checkpoint.encode(linked, "A", [])
    assert "requirement_closures" in stored["c"][1]
    assert run_checkpoint.decode(stored) == linked


# --------------------------------------------------------------------------- planner wiring


def _summary(intent_id: str, round_index: int = 1,
             stop: StopReason = StopReason.COMPLETED) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        intent_id=intent_id, worker_run_id=f"w-{intent_id}", round_index=round_index,
        intent="work", target="https://t.test/", stop_reason=stop, final_text="done",
        steps=1, tool_calls=0,
    )


def _intent_json(intent_id: str, *requirement_ids: str) -> dict[str, Any]:
    item = {
        "id": intent_id, "profile_id": "general", "intent": "work", "task": "work",
        "instructions": "do", "max_steps": 3, "max_tool_calls": 0,
    }
    if requirement_ids:
        item["requirement_ids"] = list(requirement_ids)
    return item


def _parse(spec: ObjectiveSpec, state: ExplorationState, data: dict[str, Any]):
    planner = Planner(ScriptedClient([]), ToolRegistry())
    return planner.parse_decision(spec, json.dumps(data), state)


def _req_state() -> ExplorationState:
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go",
                            (task("a1", "U1"), task("a2", "U2")))
    return ExplorationState(
        run_id="r1", round_index=1, decisions=(first,),
        summaries=(_summary("a1"), _summary("a2", stop=StopReason.MAX_STEPS)),
    )


def test_planner_blocks_premature_complete_and_accepts_closed_catalog() -> None:
    spec = ObjectiveSpec("o", requirements=REQS[:2])
    state = _req_state()
    premature = {
        "action": "complete", "summary": "done", "intents": [], "proposed_outcome": "achieved",
        "requirement_closures": [
            {"id": "U1", "status": "satisfied", "reports": ["a1"], "reason": "verified"},
        ],
    }
    with pytest.raises(PlannerError, match="unmet requirements: U2"):
        _parse(spec, state, premature)
    # a2 stopped at max_steps: not a completed report, so it cannot close U2.
    bad = copy.deepcopy(premature)
    bad["requirement_closures"].append(
        {"id": "U2", "status": "final_review", "reports": ["a2"], "reason": "r"})
    with pytest.raises(PlannerError, match="completed intents linked to U2"):
        _parse(spec, state, bad)
    good = copy.deepcopy(premature)
    good["requirement_closures"].append(
        {"id": "U2", "status": "not_applicable", "reports": ["a1"], "reason": "r"})
    # a1 is linked to U1 only.
    with pytest.raises(PlannerError, match="completed intents linked to U2"):
        _parse(spec, state, good)
    abort = {**premature, "action": "abort", "proposed_outcome": "incomplete"}
    parsed = _parse(spec, state, abort)
    assert parsed.requirement_closures == (
        {"id": "U1", "status": "satisfied", "reports": ("a1",), "reason": "verified"},
    )
    assert json.loads(decision_to_json(parsed))["requirement_closures"] == [
        {"id": "U1", "status": "satisfied", "reports": ["a1"], "reason": "verified"},
    ]


def test_planner_requires_requirement_ids_on_intents_of_a_requirement_run() -> None:
    spec = ObjectiveSpec("o", requirements=REQS[:2])
    state = _req_state()
    plain = {"action": "continue", "summary": "go", "intents": [_intent_json("b1")]}
    with pytest.raises(PlannerError, match="needs requirement_ids"):
        _parse(spec, state, plain)
    linked = {"action": "continue", "summary": "go", "intents": [_intent_json("b1", "U2")]}
    assert _parse(spec, state, linked).intents[0].requirement_ids == ("U2",)


def test_blocked_latest_round_work_holds_its_requirement_open() -> None:
    spec = ObjectiveSpec("o", requirements=REQS[:1])
    first = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("a1", "U1"), task("a3", "U1")))
    data = {
        "action": "abort", "summary": "stop", "intents": [], "proposed_outcome": "incomplete",
        "requirement_closures": [
            {"id": "U1", "status": "satisfied", "reports": ["a1"], "reason": "r"},
        ],
    }
    blocked = ExplorationState(
        run_id="r1", round_index=1, decisions=(first,), summaries=(_summary("a1"),),
        incomplete_work=(IncompleteWork("a3", 1, "tool_errors"),),
    )
    with pytest.raises(PlannerError, match="U1 has blocked linked work"):
        _parse(spec, blocked, data)
    # Twin: the same blocked work from an earlier round no longer holds U1 open.
    later = ExplorationState(
        run_id="r1", round_index=2, decisions=(first,), summaries=(_summary("a1"),),
        incomplete_work=(IncompleteWork("a3", 1, "tool_errors"),),
    )
    assert _parse(spec, later, data).requirement_closures[0]["id"] == "U1"


def test_legacy_schema_and_wire_are_unchanged_without_requirements() -> None:
    registry = _registry()
    plain = decision_schema(registry, LoopLimits(), None)
    assert decision_schema(registry, LoopLimits(), None, requirements=False) == plain
    assert "requirement_closures" not in plain["properties"]
    assert "requirement_ids" not in plain["properties"]["intents"]["items"]["properties"]
    active = decision_schema(registry, LoopLimits(), None, requirements=True)
    assert active["properties"]["requirement_closures"]["items"]["properties"]["status"] == {
        "enum": ["satisfied", "final_review", "not_applicable"]
    }
    legacy = PlannerDecision(1, PlannerAction.CONTINUE, "go", (task("w1"),))
    wire = json.loads(decision_to_json(legacy))
    assert "requirement_closures" not in wire and "requirement_ids" not in wire["intents"][0]


def _legacy_messages(spec: ObjectiveSpec, state: ExplorationState):
    return build_decision_messages(
        spec, state, _registry(), LoopLimits(), 2, compute_budgets(spec, state, None, None, None),
    )


def test_legacy_payload_places_catalog_in_prefix_and_progress_last() -> None:
    state = _req_state()
    plain = _legacy_messages(ObjectiveSpec("o"), state)
    declared = _legacy_messages(ObjectiveSpec("o", requirements=REQS[:2]), state)
    plain_payload = json.loads(plain[1].content)
    payload = json.loads(declared[1].content)
    assert "requirements" not in plain_payload and "requirement_progress" not in plain_payload
    keys = list(payload)
    assert keys.index("requirements") < keys.index("prior_summaries")
    assert keys[-1] == "requirement_progress"
    assert payload["requirements"] == [{"id": "U1", "text": REQS[0]},
                                       {"id": "U2", "text": REQS[1]}]
    assert payload["requirement_progress"] == {
        "U1": {"status": "open", "closure": None}, "U2": {"status": "open", "closure": None},
    }
    # Removing the two keys gives back the run without requirements, byte for byte.
    stripped = {k: v for k, v in payload.items()
                if k not in ("requirements", "requirement_progress")}
    assert json.dumps(stripped, ensure_ascii=False) == plain[1].content


# --------------------------------------------------------------------------- lineage payload


def _lineage_build(builder, **kwargs):
    records = tuple(fx.synthetic_record(r, 0) for r in (1, 2))
    round_input, handoff, *_ = fx.issue(records, for_round=3)
    legacy = {"objective": "o", "scope": {}, "prior_summaries": [], "executed_intent_ids": [],
              "round_index": 3, "remaining_budgets": {}, "xss_guidance": "g"}
    return builder.decide_payload(
        legacy, round_input, handoff, expected_run_id=fx.RUN_ID, round_index=3,
        expected_policy_id=POLICY_1.policy_id, open_required_work={}, **kwargs,
    )


def test_lineage_builder_parity_without_an_active_tracker() -> None:
    builder = LineagePayloadBuilder("@intent_lineage_guidance")
    base = json.dumps(_lineage_build(builder), ensure_ascii=False)
    for argument in (None, NoopRequirementTracker(), CatalogRequirementTracker()):
        out = _lineage_build(builder, requirement_tracker=argument)
        assert json.dumps(out, ensure_ascii=False) == base


def test_lineage_builder_places_static_catalog_before_guidance_and_progress_last() -> None:
    builder = LineagePayloadBuilder("@intent_lineage_guidance")
    base = _lineage_build(builder)
    t = tracker()
    out = _lineage_build(builder, requirement_tracker=t)
    keys = list(out)
    assert keys[keys.index("requirements") + 1] == "xss_guidance"  # hoisted guidance
    assert keys.index("requirements") < keys.index("intent_lineage_guidance")
    assert keys[-1] == "requirement_progress"
    assert out["requirements"] == t.static_payload_view()
    assert {k: v for k, v in out.items()
            if k not in ("requirements", "requirement_progress")} == base
    assert list(base) == [k for k in keys if k not in ("requirements", "requirement_progress")]


# --------------------------------------------------------------------------- experiment-1


def test_experiment_requirements_are_optional_validated_and_round_trip(tmp_path) -> None:
    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    assert plain.requirements == () and "requirements" not in plain.to_dict()
    declared = load_experiment(
        write(tmp_path, {**BASE, "requirements": [" Test login ", "Check BOLA"]}, "req.json")
    )
    assert declared.requirements == ("Test login", "Check BOLA")
    assert declared.to_dict()["requirements"] == ["Test login", "Check BOLA"]
    # The parity: with requirements removed, the export is the plain run's export.
    exported = declared.to_dict()
    exported.pop("requirements")
    assert exported == plain.to_dict()
    for bad in (["a", "a"], [""], "abc", [1]):
        with pytest.raises(ExperimentError, match=r"\$\.requirements"):
            load_experiment(write(tmp_path, {**BASE, "requirements": bad}, "bad.json"))


# --------------------------------------------------------------------------- protocols


def test_trackers_and_bundle_satisfy_the_protocol_seams() -> None:
    assert isinstance(NoopRequirementTracker(), RequirementTracker)
    assert isinstance(tracker(), RequirementTracker)
    assert not isinstance(object(), RequirementTracker)
    builder = LineagePayloadBuilder("@g")
    assert isinstance(builder, PayloadBuilder)

    class Projector:
        def project(self, payload, *, current_round, pinned_ids=(), minimal=False,
                    threshold_bytes=None, system_bytes=0):
            return dict(payload)

        def recall(self, projected_payload, full_payload, round_index, *, budget_bytes=None,
                   system_bytes=0):
            return dict(projected_payload)

    assert isinstance(Projector(), LedgerProjector)
    ops = fx.FakeLineageOps() if hasattr(fx, "FakeLineageOps") else None
    bundle = LineageBundle(ops=ops, payload_builder=builder)  # type: ignore[arg-type]
    assert bundle.projector is None and bundle.requirements is None
    full = LineageBundle(ops=ops, payload_builder=builder,  # type: ignore[arg-type]
                         projector=Projector(), requirements=tracker())
    assert isinstance(full.requirements, RequirementTracker)
    with pytest.raises(AttributeError):
        full.requirements = None  # type: ignore[misc]
    if ops is not None:
        assert isinstance(ops, LineageOps)


# --------------------------------------------------------------------------- review fixes (P1)
# Codex review of 59ccdb6..7528ad8: (1) engine completion backstop, (2) disclosure hygiene,
# (3) UI save keeps the catalog, (4) catalog size fits the UI recovery record.


def _engine(decisions, spec):
    from test_time_budgets import FakePlanner, FakeWorker

    from base_harness.engine import ExplorationEngine

    return ExplorationEngine(FakePlanner(list(decisions)), FakeWorker()).run(spec)


def test_engine_refuses_complete_with_open_requirements_from_any_planner() -> None:
    from base_harness.types import EngineStopReason, RunLifecycleStatus

    spec = ObjectiveSpec("offline", requirements=REQS[:2])
    first = PlannerDecision(0, PlannerAction.CONTINUE, "go", (task("w1", "U1", "U2"),))
    # A planner that never validates (FakePlanner) closes U1 only and declares complete.
    premature = decision("complete", closures=[closure("U1", "w1")], round_index=2)
    result = _engine([first, premature], spec)
    assert result.status is RunLifecycleStatus.FAILED
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "unmet requirements: U2" in result.error
    # Twin: the same run closing both requirements completes.
    full = decision("complete", round_index=2, closures=[
        closure("U1", "w1"), closure("U2", "w1", status="not_applicable"),
    ])
    done = _engine([first, full], spec)
    assert done.stop_reason is EngineStopReason.PLANNER_COMPLETED
    # Without requirements the engine gate is inert.
    plain = _engine([PlannerDecision(0, PlannerAction.CONTINUE, "go", (task("w1"),)),
                     decision("complete", round_index=2)], ObjectiveSpec("offline"))
    assert plain.stop_reason is EngineStopReason.PLANNER_COMPLETED


def test_engine_refuses_complete_citing_an_unlinked_report() -> None:
    from base_harness.types import EngineStopReason

    spec = ObjectiveSpec("offline", requirements=REQS[:1])
    first = PlannerDecision(0, PlannerAction.CONTINUE, "go", (task("w1", "U1"),))
    forged = decision("complete", closures=[closure("U1", "never-ran")], round_index=2)
    result = _engine([first, forged], spec)
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "never-ran" not in result.error  # model text is not echoed


def test_validation_errors_never_echo_model_supplied_ids() -> None:
    secret_intent, secret_report = "sk-live-intent-ID", "AKIA-report-ID"
    t = tracker()
    d = decision("continue", task(secret_intent), task(secret_intent + "2", "U9"),
                 closures=[closure("U1", secret_report)])
    errors = t.validate_decision(d, completed_intent_ids={})
    text = "\n".join(errors)
    assert errors and secret_intent not in text and secret_report not in text
    assert "intents[0] needs requirement_ids" in text and "reports[0]" in text


def test_progress_view_omits_the_closure_reason() -> None:
    t = tracker()
    t.apply_decision(decision("abort", closures=[closure("U1", "i1", reason="token=SECRET")]))
    assert t.progress_payload_view()["U1"] == {
        "status": "satisfied", "closure": {"reports": ["i1"]},
    }
    assert "SECRET" not in json.dumps(t.progress_payload_view())
    assert t.state()[0]["closure"]["reason"] == "token=SECRET"  # kept, out of prompts


def test_lineage_progress_drops_excluded_report_ids() -> None:
    builder = LineagePayloadBuilder("@intent_lineage_guidance")
    t = tracker()
    t.apply_decision(decision("abort", closures=[closure("U1", "leak-RUNSECRET", "visible-1")]))
    host = fx.FakeLineageHost()
    host.add_secret("RUNSECRET")  # an ID fingerprinted as a run secret after it was accepted
    records = tuple(fx.synthetic_record(r, 0) for r in (1, 2))
    round_input, handoff, *_ = fx.issue(records, for_round=3, host=host)
    assert round_input.exclusion.excluded_identifier("leak-RUNSECRET")
    legacy = {"objective": "o", "scope": {}, "prior_summaries": [], "executed_intent_ids": [],
              "round_index": 3, "remaining_budgets": {}}
    out = builder.decide_payload(
        legacy, round_input, handoff, expected_run_id=fx.RUN_ID, round_index=3,
        expected_policy_id=POLICY_1.policy_id, open_required_work={}, requirement_tracker=t,
    )
    assert out["requirement_progress"]["U1"] == {
        "status": "satisfied", "closure": {"reports": ["visible-1"]},
    }
    assert "RUNSECRET" not in json.dumps(out)


def test_lineage_progress_filters_with_the_exclusion_state() -> None:
    """Direct check of the filter against a stub exclusion and a tombstoned record."""
    from types import SimpleNamespace

    from base_harness.planner.lineage_payload import _visible_progress

    round_input = SimpleNamespace(
        exclusion=SimpleNamespace(excluded_identifier=lambda value: value == "fingerprinted"),
        snapshot=SimpleNamespace(records=(SimpleNamespace(intent_id="tomb", redacted=True),
                                          SimpleNamespace(intent_id="kept", redacted=False))),
    )
    progress = {"U1": {"status": "satisfied",
                       "closure": {"reports": ["fingerprinted", "tomb", "kept"], "reason": "x"}},
                "U2": {"status": "open", "closure": None}}
    assert _visible_progress(progress, round_input) == {  # type: ignore[arg-type]
        "U1": {"status": "satisfied", "closure": {"reports": ["kept"]}},
        "U2": {"status": "open", "closure": None},
    }


def test_catalog_total_size_is_bounded() -> None:
    from base_harness.requirements import MAX_REQUIREMENTS_TOTAL_BYTES

    assert MAX_REQUIREMENTS_TOTAL_BYTES == 64 * 1024
    # 9 entries of 8000 chars: each entry is in bounds, the catalog is not.
    with pytest.raises(RequirementError, match="bytes"):
        CatalogRequirementTracker([f"{i}" + "x" * 7999 for i in range(9)])
    # Control characters are measured as their JSON escapes (6 bytes each).
    with pytest.raises(RequirementError, match="bytes"):
        CatalogRequirementTracker([f"{i}a" + "\x01" * 1500 for i in range(10)])
    # Twin: a catalog just under the bound is accepted.
    assert len(CatalogRequirementTracker([f"{i}" + "x" * 7999 for i in range(8)]).catalog()) == 8


def test_experiment_rejects_an_oversized_catalog(tmp_path) -> None:
    big = [f"{i}" + "가" * 2999 for i in range(8)]  # 3 UTF-8 bytes per char: ~72 KiB
    with pytest.raises(ExperimentError, match=r"\$\.requirements"):
        load_experiment(write(tmp_path, {**BASE, "requirements": big}, "big.json"))


def test_ui_unrelated_save_keeps_the_stored_catalog(tmp_path) -> None:
    from tests.test_ui_job_edit_guards import (
        _get,
        _output_fixture,
        _put,
        _server,
        _sheet_edit,
        _stored,
    )

    path = _output_fixture(tmp_path, "j", None, requirements=list(REQS))
    with _server(tmp_path) as (_svc, srv):
        status, out = _put(srv, "j", _sheet_edit(tmp_path, _get(srv, "j")))
        assert status == 200, out
    stored = _stored(tmp_path, "j")
    assert stored["objective"].endswith("Edited.")
    assert stored["requirements"] == list(REQS)
    assert load_experiment(path).requirements == REQS


def test_ui_start_and_recovery_rebuild_a_maximal_catalog(tmp_path, monkeypatch) -> None:
    from tests.test_ui_existing_jobs import _http_json
    from tests.test_ui_job_edit_guards import _output_fixture
    from tests.test_ui_jobs_verification_config import OWNER, _recording_service

    # Near the bound with 3-byte characters (the largest accepted catalog shape).
    catalog = [f"{i}" + "가" * 2600 for i in range(8)]
    _output_fixture(tmp_path, "j", None, requirements=catalog)
    service, _built = _recording_service(tmp_path, monkeypatch)
    try:
        from base_harness.ui_jobs import UiJobServer

        with UiJobServer(service, port=0) as server:
            status, out = _http_json(
                f"{server.url}/jobs/j/start", method="POST",
                body={"start_request_id": "req-iter49-req-0001"},
            )
            assert status == 201, out
            (run_dir,) = (tmp_path / "runs").glob("j-*")
            record = service._authorize_run(OWNER, run_dir.name)
            prepared, binding = service._rebuild_for_recovery(OWNER, record, review=False)
            assert binding is None and prepared is not None
            assert prepared.spec.requirements == tuple(catalog)
            service._close_unregistered_harness(prepared.harness)
    finally:
        service.close()


# --------------------------------------------------------------------------- review round 2


def test_engine_strips_unchecked_closures_from_a_continue_before_recording() -> None:
    from test_time_budgets import FakePlanner, FakeWorker

    from base_harness.engine import ExplorationEngine
    from base_harness.types import EngineStopReason

    spec = ObjectiveSpec("offline", requirements=REQS[:2])
    first = PlannerDecision(0, PlannerAction.CONTINUE, "go", (task("w1", "U1", "U9", "U1"),))
    # A non-validating planner closes U2 citing a report that never ran, on a CONTINUE.
    forged = decision("continue", task("w2", "U2"),
                      closures=[closure("U2", "ghost")], round_index=2)
    valid = decision("continue", task("w3", "U2"),
                     closures=[closure("U1", "w1")], round_index=3)
    final = decision("complete", round_index=4, closures=[closure("U2", "w2")])
    planner = FakePlanner([first, forged, valid, final])
    result = ExplorationEngine(planner, FakeWorker()).run(spec)
    recorded = result.state.decisions
    # Unknown and repeated links are cut to catalog IDs before anything is recorded.
    assert recorded[0].intents[0].requirement_ids == ("U1",)
    assert recorded[1].requirement_closures == ()  # the forged closure never reached history
    assert recorded[2].requirement_closures == (closure("U1", "w1"),)  # a valid one did
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    replay = tracker()
    replay.restore_from_decisions(recorded)  # the recorded history replays
    assert [row["status"] for row in replay.state()[:2]] == ["satisfied", "satisfied"]


def test_engine_refuses_a_complete_with_invalid_closures_before_any_rewrite() -> None:
    from test_time_budgets import FakePlanner, FakeWorker

    from base_harness.engine import ExplorationEngine
    from base_harness.types import EngineStopReason

    spec = ObjectiveSpec("offline", requirements=REQS[:1])
    first = PlannerDecision(0, PlannerAction.CONTINUE, "go", (task("w1", "U1"),))
    forged = decision("complete", closures=[closure("U1", "ghost-report")], round_index=2)
    result = ExplorationEngine(FakePlanner([first, forged]), FakeWorker()).run(spec)
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert result.error.startswith("planner completion refused: requirement_closures[0]")
    assert "ghost-report" not in result.error
    assert all(not d.requirement_closures for d in result.state.decisions)


def test_engine_sees_blocked_work_of_the_latest_worker_round() -> None:
    from test_time_budgets import FakePlanner, FakeWorker

    from base_harness.engine import ExplorationEngine
    from base_harness.types import EngineStopReason

    def fail_w2(intent):
        if intent.id == "w2":
            raise RuntimeError("worker crashed")

    spec = ObjectiveSpec("offline", requirements=REQS[:1])
    first = PlannerDecision(0, PlannerAction.CONTINUE, "go", (task("w1", "U1"), task("w2", "U1")))
    close = decision("complete", closures=[closure("U1", "w1")], round_index=2)
    result = ExplorationEngine(FakePlanner([first, close]), FakeWorker(fail_w2)).run(spec)
    incomplete = {(w.intent_id, w.round_index) for w in result.state.incomplete_work}
    assert ("w2", 1) in incomplete  # w2's linked work blocked in round 1, the latest one
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "U1 has blocked linked work" in result.error
    # Twin: without the blocked sibling the same closure completes the run.
    clean = ExplorationEngine(
        FakePlanner([PlannerDecision(0, PlannerAction.CONTINUE, "go", (task("w1", "U1"),)),
                     close]), FakeWorker(),
    ).run(spec)
    assert clean.stop_reason is EngineStopReason.PLANNER_COMPLETED


@pytest.mark.parametrize("lineage", [False, True], ids=["legacy", "lineage"])
def test_requirement_schema_errors_name_positions_never_model_values(lineage) -> None:
    from base_harness.planner.iterative import _lineage_schema_error_messages, _schema_error_message

    secret = "sk-LEAKED-VALUE"
    schema = decision_schema(_registry(), LoopLimits(), None, requirements=True)
    data = {
        "action": "continue", "summary": "go",
        "intents": [{**_intent_json("b1"), "requirement_ids": [secret, "U1", "U1"]}],
        "requirement_closures": [
            {"id": secret, "status": secret, "reports": [secret, secret], "reason": "r",
             secret: 1},
            secret,
        ],
    }
    from jsonschema import Draft202012Validator

    errors = list(Draft202012Validator(schema).iter_errors(data))
    messages = (_lineage_schema_error_messages(errors) if lineage
                else [_schema_error_message(e) for e in errors])
    text = "\n".join(messages)
    assert errors and secret not in text
    for expected in (
        "invalid decision at intents.0.requirement_ids.0: pattern",
        "invalid decision at intents.0.requirement_ids: unique_items",
        "invalid decision at requirement_closures.0.id: pattern",
        "invalid decision at requirement_closures.0.status: enum",
        "invalid decision at requirement_closures.0.reports: unique_items",
        "invalid decision at requirement_closures.0: additional_properties",
        "invalid decision at requirement_closures.1: type",
    ):
        assert expected in messages, (expected, messages)


def test_planner_retry_prompt_does_not_echo_malformed_requirement_values() -> None:
    secret = "sk-LEAKED-VALUE"
    spec = ObjectiveSpec("o", requirements=REQS[:2])
    data = {"action": "continue", "summary": "go",
            "intents": [_intent_json("b1", "U1")],
            "requirement_closures": [
                {"id": "U1", "status": "satisfied", "reports": [secret, secret], "reason": "r"},
            ]}
    with pytest.raises(PlannerError) as caught:
        _parse(spec, _req_state(), data)
    assert secret not in str(caught.value)
    assert "requirement_closures.0.reports: unique_items" in str(caught.value)


def test_engine_checks_closures_before_a_bola_replan_rewrites_the_complete() -> None:
    from dataclasses import replace as _replace

    from test_planner_defects import BOLA_RUN, _FakePlanner, _FakeWorker
    from test_planner_defects import _task as _defect_task

    from base_harness.engine import ExplorationEngine
    from base_harness.types import BolaApiCandidate, EngineStopReason, RunConstraints

    lead = BolaApiCandidate(
        "bola_post_0", "POST", "https://bank.example/api/profiles/0",
        "javascript", "discover", "w-discover", "inventory", "bundle",
    )

    class Worker(_FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            if intent.id == "discover":
                return _replace(artifact, summary=_replace(
                    artifact.summary, discovered_bola_candidates=(lead,),
                ))
            return artifact

    def run(early_closures):
        early = decision("complete", closures=early_closures, round_index=2)
        planner = _FakePlanner([
            PlannerDecision(1, PlannerAction.CONTINUE, "go",
                            (_replace(_defect_task("discover"), requirement_ids=("U1",)),)),
            _replace(early, summary="early complete"),
            PlannerDecision(3, PlannerAction.CONTINUE, "go", (_replace(
                _defect_task("investigate"), bola_candidate_id=lead.candidate_id,
                requirement_ids=("U1",)),)),
            decision("complete", round_index=4),
        ])
        planner.snapshot = BOLA_RUN["snapshot"]
        spec = ObjectiveSpec("Check BOLA", constraints=RunConstraints(max_rounds=6),
                             metadata=BOLA_RUN["metadata"], requirements=REQS[:1])
        return ExplorationEngine(planner, Worker()).run(spec)

    forged = run([closure("U1", "ghost-report")])
    # The forged closure is refused before the replan could record it as a continue.
    assert forged.stop_reason is EngineStopReason.PLANNER_ERROR
    assert forged.error.startswith("planner completion refused: requirement_closures[0]")
    assert all(not d.requirement_closures for d in forged.state.decisions)
    # Twin: a valid closure on the early complete survives its rewrite into a replan continue.
    valid = run([closure("U1", "discover")])
    converted = [d for d in valid.state.decisions if d.summary == "early complete"]
    assert [(d.action, d.requirement_closures) for d in converted] == [
        (PlannerAction.CONTINUE, (closure("U1", "discover"),)),
    ]
    assert valid.stop_reason is EngineStopReason.PLANNER_COMPLETED
