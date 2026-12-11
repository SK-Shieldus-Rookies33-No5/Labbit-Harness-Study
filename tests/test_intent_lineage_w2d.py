"""Wave 2 slice D contract tests: engine admission, journal, sealing and the grant fence.

RFC v6 sections 5.5, 5.6, 3.4 (seal, issue, G2), 9.1, 9.3 slice D and the D-* rows of section 10.
Contract owners: `engine/lineage.py` (G0, G1, G2, seal, issue), `engine/run_state.py` (journal),
`engine/runtime.py` (call sites), `engine/permissions.py` (GrantWithdrawal, GrantFence),
`policy/guard.py` and `policy/approvals.py` (revoke and liveness at the spend), `app.py`
(LineageHost adapter, grant index, fence). Expected values come from the RFC or are written in the
test, never read back from the code under test. Scripted planner and worker doubles are used:
these are contract tests, not provider verification.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from lineage_fakes import RUN_ID, FakeLineageHost

from base_harness.app import (
    _build_worker_user_message,
    _GrantIndex,
    _RunLineageHost,
)
from base_harness.config import Approval, PolicyConfig
from base_harness.engine import CancellationToken, ExplorationEngine, lineage
from base_harness.engine.lineage import (
    EngineLineageOps,
    RoundAdmission,
    lineage_wrap_bytes,
    merge_prerequisites,
)
from base_harness.engine.permissions import (
    NO_WITHDRAWAL,
    GrantWithdrawal,
    PermissionWindow,
    _permission_digest,
)
from base_harness.engine.run_state import EntryState, _RunAccumulator
from base_harness.engine.runtime import _ReviewedPermission
from base_harness.errors import PermissionRequestDenied
from base_harness.intent_context import (
    MAX_WORKER_VIEW_BUNDLE_BYTES,
    POLICY_1,
    WORKER_VIEW_WRAP_BYTES,
    IntentContextConflict,
    IntentContextStore,
    LineageContractError,
    LineageFault,
    SkipKind,
    SnapshotFault,
    artifact_clean,
    build_entry_record,
    build_policy,
    dependency_unmet_reason,
    disclose_prior_intent,
    render_worker_view,
    reproject,
    require_round_input,
)
from base_harness.policy import DefaultPolicyGuard
from base_harness.policy.approvals import ApprovalLedger
from base_harness.redaction import escape_fence_delimiters
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EngineEventType,
    EngineStopReason,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    PlannerFinalization,
    RunConstraints,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolActivitySummary,
    ToolSpec,
    ToolStatus,
    WorkerExecutionArtifact,
    to_jsonable,
)

RUN = RUN_ID
ORIGIN = "https://bank.example"
SKIPPED = EngineEventType.INTENT_SKIPPED.value
SCHEDULED = EngineEventType.INTENT_SCHEDULED.value
DECISION = EngineEventType.PLANNER_DECISION.value
PERMISSION = EngineEventType.PERMISSION_DECISION.value
LINEAGE = "intent_lineage"
RUNTIME = Path(__file__).resolve().parents[1] / "src" / "base_harness" / "engine" / "runtime.py"


# --------------------------------------------------------------------------- doubles


def _task(
    identifier: str, *, profile: str = "general", refs: tuple[str, ...] = (),
    depends: tuple[str, ...] = (), discovery: tuple[str, ...] = (), steps: int = 2,
    tools: int = 1, target: str = "",
) -> IntentTask:
    return IntentTask(
        identifier, f"do {identifier}", f"task {identifier}", "instructions", (), steps, tools,
        target=target, profile_id=profile, depends_on=depends, discovery_ids=discovery,
        prior_intent_refs=refs,
    )


def _go(*intents: IntentTask, requests=(), owners=None) -> PlannerDecision:
    return PlannerDecision(
        0, PlannerAction.CONTINUE, "go", tuple(intents), permission_requests=tuple(requests),
        permission_intents=dict(owners or {}),
    )


def _done() -> PlannerDecision:
    return PlannerDecision(0, PlannerAction.COMPLETE, "done")


def _get(path: str, calls: int = 3) -> dict[str, Any]:
    return {"tool": "http_request", "method": "GET", "url": ORIGIN + path, "max_calls": calls}


class Planner:
    """Scripted planner: each decide() consumes one decision (or a callable of the call index)."""

    def __init__(self, decisions, *, on_decide: Callable[[int, dict], None] | None = None,
                 revision: Callable[[dict], dict] | None = None) -> None:
        self.decisions = list(decisions)
        self.on_decide = on_decide
        self.revision = revision
        self.calls: list[dict[str, Any]] = []
        self.finalize_kwargs: list[dict[str, Any]] = []

    def decide(self, spec, state, **kwargs):
        self.calls.append(kwargs)
        if self.on_decide is not None:
            self.on_decide(len(self.calls), kwargs)
        if not self.decisions:
            return _done()
        return self.decisions.pop(0)

    def finalize(self, spec, state, **kwargs):
        self.finalize_kwargs.append(kwargs)
        return PlannerFinalization(text="synthesis")

    def revise_permission(self, request, **_kwargs):
        if self.revision is not None:
            return self.revision(request)
        return {**request, "url": request["url"].split("?")[0], "max_calls": 1}


class Worker:
    """Records starts and keyword arguments; consistent artifacts (sealable records)."""

    def __init__(self, *, raise_for=(), fail_for=(), delays=None, transactions=None,
                 on_start: Callable[[IntentTask, dict], None] | None = None) -> None:
        self.raise_for = set(raise_for)
        self.fail_for = set(fail_for)
        self.delays = dict(delays or {})
        self.transactions = dict(transactions or {})
        self.on_start = on_start
        self.started: list[str] = []
        self.kwargs: dict[str, dict[str, Any]] = {}
        self.finished: list[str] = []
        self._lock = threading.Lock()

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        with self._lock:
            self.started.append(intent.id)
            self.kwargs[intent.id] = kwargs
        if self.on_start is not None:
            self.on_start(intent, kwargs)
        if intent.id in self.delays:
            time.sleep(self.delays[intent.id])
        if intent.id in self.raise_for:
            raise RuntimeError(f"EXCEPTION-SENTINEL-{intent.id}")
        worker = f"w-{intent.id}"
        stop = StopReason.MAX_STEPS if intent.id in self.fail_for else StopReason.COMPLETED
        text = f"done {intent.id}"
        keys = tuple(self.transactions.get(intent.id, ()))
        summary = IntentExecutionSummary(
            intent.id, worker, round_index, intent.intent, intent.target, stop, text, 1, 1,
            # One successful call: a SHAREABLE record needs one (design 4.1).
            tool_activities=(ToolActivitySummary("c0", "http_request", ToolStatus.OK),),
            transaction_ids=keys, progressed=True,
        )
        result = RunResult(worker, intent.task, stop, text, (), 1, 0, "t0", "t1")
        with self._lock:
            self.finished.append(intent.id)
        return WorkerExecutionArtifact(
            intent.id, worker, result, "", "", summary=summary,
            masked_transactions={key: {"id": key} for key in keys},
        )


class RecordingOps(EngineLineageOps):
    """The production ops, recording the store, accumulator, admissions and seal results."""

    def __init__(self) -> None:
        self.store: IntentContextStore | None = None
        self.acc: _RunAccumulator | None = None
        self.admissions: list[RoundAdmission] = []
        self.sealed: list[int] = []
        self.inputs: list[Any] = []

    def seal_round(self, store, journal, **kwargs):
        self.store, self.acc = store, journal
        appended = super().seal_round(store, journal, **kwargs)
        self.sealed.append(appended)
        return appended

    def issue_round(self, store, journal, **kwargs):
        pair = super().issue_round(store, journal, **kwargs)
        self.inputs.append(pair)
        return pair

    def receive_decision(self, decision, **kwargs):
        working, admission = super().receive_decision(decision, **kwargs)
        self.admissions.append(admission)
        return working, admission


def _constraints(mode: str = LINEAGE, **overrides: Any) -> RunConstraints:
    values: dict[str, Any] = dict(
        max_rounds=3, max_total_steps=80, max_total_intents=30, max_total_tool_calls=80,
        max_intents_per_round=8, max_run_seconds=None, context_mode=mode,
    )
    values.update(overrides)
    return RunConstraints(**values)


def _run(planner, worker, *, mode: str = LINEAGE, host: Any = "default", ops=None,
         token=None, window=None, gate=None, recovery_gate=None, fence=None,
         required_work=None, **constraints: Any):
    events: list[Any] = []
    if host == "default":
        host = FakeLineageHost() if mode == LINEAGE else None
    ops = ops if ops is not None else RecordingOps()
    engine = ExplorationEngine(
        planner, worker, lineage_host=host, lineage_ops=ops, permission_gate=gate,
        permission_recovery_gate=recovery_gate, grant_fence=fence,
    )
    spec = ObjectiveSpec(
        "Goal", constraints=_constraints(mode, **constraints),
        required_work=dict(required_work or {}),
    )
    result = engine.run(
        spec, run_id=RUN, on_event=events.append, cancel_token=token,
        permission_window=window,
    )
    return result, events, ops


def _skips(events) -> list[tuple[str, str]]:
    return [(e.intent_id, e.data["reason"]) for e in events if e.event == SKIPPED]


def _journal(acc: _RunAccumulator, round_index: int | None = None):
    return [
        (e.round_index, e.entry_seq, e.intent_id, e.attempt, e.state, e.skip_kind, e.reason_code)
        for e in acc.lineage_entries(10_000)
        if round_index is None or e.round_index == round_index
    ]


def _records(ops: RecordingOps, host: Any = None):
    assert ops.store is not None
    state = (host or FakeLineageHost()).exclusion_state(RUN)
    round_input = ops.store.issue_round_input(for_round=99, exclusion=state, accounts=None)
    return round_input.snapshot.records


def _host_text(events) -> str:
    return json.dumps([to_jsonable(e) for e in events], ensure_ascii=False)


# --------------------------------------------------------------------------- D-1


def test_d1_legacy_run_is_untouched_no_journal_no_lineage_keyword():
    planner = Planner([_go(_task("a1"), _task("b1")), _done()])
    worker = Worker()
    result, events, ops = _run(planner, worker, mode="legacy")
    assert all("intent_context" not in call and "lineage_handoff" not in call
               for call in planner.calls)
    assert all("intent_context" not in call for call in planner.finalize_kwargs)
    assert ops.sealed == [] and ops.admissions == [] and ops.store is None
    decision = next(e for e in events if e.event == DECISION)
    assert list(decision.data["intent_ids"]) == ["a1", "b1"]
    assert sorted(worker.started) == ["a1", "b1"]
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED
    assert result.skipped_intent_ids == ()
    # No worker receives a prerequisite in legacy mode without dependencies or discoveries.
    assert all("prerequisite_outputs" not in kwargs for kwargs in worker.kwargs.values())
    assert all("prior_intent_refs" not in e.data for e in events if e.event == SCHEDULED)


def test_d1_legacy_accumulator_has_no_journal_and_note_skipped_is_the_baseline_append():
    acc = _RunAccumulator(RUN, ObjectiveSpec("Goal"))
    assert acc.lineage_journal is None
    assert acc.note_skipped("x1", 1, "budget") == "x1"
    assert acc.skipped_intent_ids == ["x1"]
    acc.note_dispatched("x1", _task("x1"), 1)
    acc.note_executed("x1", 0, 1)
    acc.settle(5, cancelled=True)
    assert acc.lineage_entries(5) == []


# --------------------------------------------------------------------------- D-2


def test_d2_ledger_order_is_decision_order_whatever_the_completion_order():
    planner = Planner([_go(_task("s1"), _task("s2"), _task("s3")), _done()])
    worker = Worker(delays={"s1": 0.3, "s2": 0.15})
    result, _events, ops = _run(planner, worker, max_concurrency=3)
    assert worker.finished == ["s3", "s2", "s1"]
    rows = _journal(ops.acc, 1)
    assert [(r[1], r[2], r[4]) for r in rows] == [
        (0, "s1", EntryState.EXECUTED), (1, "s2", EntryState.EXECUTED),
        (2, "s3", EntryState.EXECUTED),
    ]
    records = _records(ops)
    assert [(r.round_index, r.entry_seq, r.intent_id) for r in records] == [
        (1, 0, "s1"), (1, 1, "s2"), (1, 2, "s3"),
    ]
    assert result.status is RunLifecycleStatus.COMPLETED


def test_d2_kinds_follow_the_state_reached_budget_exception_and_early_return():
    # Fixture: k1 runs and raises (dispatched, no artifact); k2 is never started because the
    # worker failure aborts the rest (run_one early return: recorded, unstarted); k3 is dropped
    # by the fit (received, not admitted).
    planner = Planner([_go(_task("k1"), _task("k2"), _task("k3")), _done()])
    worker = Worker(raise_for={"k1"})
    result, events, ops = _run(
        planner, worker, max_concurrency=1, stop_on_worker_failure=True,
        max_intents_per_round=2,
    )
    expected = {
        "k1": (SkipKind.NO_ARTIFACT, "worker_error"),
        "k2": (SkipKind.UNSTARTED, "skipped"),
        "k3": (SkipKind.NOT_ADMITTED, "budget"),
    }
    rows = {r[2]: (r[5], r[6]) for r in _journal(ops.acc, 1)}
    assert rows == expected
    assert worker.started == ["k1"]
    assert result.stop_reason is EngineStopReason.WORKER_FAILED
    # The exception text never reaches the journal or a sealed record.
    records = _records(ops)
    assert "EXCEPTION-SENTINEL" not in repr(records)
    assert "EXCEPTION-SENTINEL" not in repr(ops.acc.lineage_entries(9))
    assert [(r.intent_id, r.card.skip_kind) for r in records] == [
        ("k1", SkipKind.NO_ARTIFACT), ("k2", SkipKind.UNSTARTED), ("k3", SkipKind.NOT_ADMITTED),
    ]


def test_d2_queued_future_cancelled_at_shutdown_is_unstarted():
    # Two workers: q1 holds the only slot past the cancellation grace; q2 is queued and dropped
    # at shutdown without running (recorded, unstarted, reason cancelled).
    token = CancellationToken()

    def cancel_after_start(intent, _kwargs):
        if intent.id == "q1":
            token.cancel("stop")

    planner = Planner([_go(_task("q1"), _task("q2"))])
    worker = Worker(delays={"q1": 0.0}, on_start=cancel_after_start)
    result, _events, ops = _run(planner, worker, token=token, max_concurrency=1)
    rows = {r[2]: (r[4], r[5], r[6]) for r in _journal(ops.acc, 1)}
    assert worker.started == ["q1"]
    assert rows["q2"] == (EntryState.SKIPPED, SkipKind.UNSTARTED, "cancelled")
    assert result.status is RunLifecycleStatus.CANCELLED


# --------------------------------------------------------------------------- D-2b


def _legacy_and_lineage(script: Callable[[], tuple[list, Worker]], **kw):
    out = {}
    for mode in ("legacy", LINEAGE):
        decisions, worker = script()
        token = kw.get("token_factory", lambda: None)()
        planner = Planner(decisions, on_decide=kw.get("on_decide_factory", lambda t: None)(token))
        out[mode] = _run(planner, worker, mode=mode, token=token,
                         **{k: v for k, v in kw.items() if k not in {
                             "token_factory", "on_decide_factory"}})
    return out


def _assert_reconciled(ops: RecordingOps, legacy_result, lineage_result, legacy_events,
                       lineage_events) -> None:
    # Canonical outputs equal a legacy run of the same script.
    assert lineage_result.skipped_intent_ids == legacy_result.skipped_intent_ids
    assert _skips(lineage_events) == _skips(legacy_events)
    assert [to_jsonable(w) for w in lineage_result.state.incomplete_work] == [
        to_jsonable(w) for w in legacy_result.state.incomplete_work
    ]
    # Every received intent has exactly one terminal entry and one sealed record.
    entries = [e for e in ops.acc.lineage_entries(10_000) if e.state is not EntryState.REJECTED_ID]
    assert all(e.state in (EntryState.EXECUTED, EntryState.SKIPPED) for e in entries)
    records = _records(ops)
    assert [(r.round_index, r.entry_seq) for r in records] == [
        (e.round_index, e.entry_seq) for e in entries
    ]
    received = [t.id for a in ops.admissions for t in a.tasks.values()]
    assert sorted(e.intent_id for e in entries) == sorted(received)


def test_d2b_cancellation_between_decision_acceptance_and_g1():
    # The token is cancelled inside decide() (after acceptance, before the gate), so the
    # immediate cancellation branch runs. Expected list fixed here: three intents, one
    # not_admitted entry each with reason cancelled, attempt 1, in decision order.
    expected = [
        (1, 0, "c1", 1, EntryState.SKIPPED, SkipKind.NOT_ADMITTED, "cancelled"),
        (1, 1, "c2", 1, EntryState.SKIPPED, SkipKind.NOT_ADMITTED, "cancelled"),
        (1, 2, "c3", 1, EntryState.SKIPPED, SkipKind.NOT_ADMITTED, "cancelled"),
    ]
    runs = _legacy_and_lineage(
        lambda: ([_go(_task("c1"), _task("c2"), _task("c3"))], Worker()),
        token_factory=CancellationToken,
        on_decide_factory=lambda token: (lambda _n, _kw: token.cancel("operator")),
    )
    (lr, le, _), (r, e, ops) = runs["legacy"], runs[LINEAGE]
    assert _journal(ops.acc) == expected
    assert _journal(ops.acc) != []
    assert r.status is RunLifecycleStatus.CANCELLED
    _assert_reconciled(ops, lr, r, le, e)
    assert [(rec.intent_id, rec.card.skip_kind) for rec in _records(ops)] == [
        ("c1", SkipKind.NOT_ADMITTED), ("c2", SkipKind.NOT_ADMITTED),
        ("c3", SkipKind.NOT_ADMITTED),
    ]


@pytest.mark.parametrize("exit_name", [
    "planner_complete", "planner_abort", "budget_stop", "worker_failure", "deadline_no_time",
])
def test_d2b_every_exit_reconciles_with_the_legacy_run(exit_name):
    def script():
        if exit_name == "planner_complete":
            return [_go(_task("e1"), _task("e2")), _done()], Worker()
        if exit_name == "planner_abort":
            abort = PlannerDecision(0, PlannerAction.ABORT, "x", stop_reason="no")
            return [_go(_task("e1")), abort], Worker()
        if exit_name == "budget_stop":
            return [_go(_task("e1", steps=30), _task("e2", steps=30))], Worker()
        if exit_name == "worker_failure":
            return [_go(_task("e1"), _task("e2"))], Worker(raise_for={"e1"})
        return [_go(_task("e1"))], Worker()

    kw: dict[str, Any] = {}
    if exit_name == "budget_stop":
        kw["max_total_steps"] = 40
    if exit_name == "worker_failure":
        kw.update(stop_on_worker_failure=True, max_concurrency=1)
    runs = _legacy_and_lineage(script, **kw)
    (lr, le, _), (r, e, ops) = runs["legacy"], runs[LINEAGE]
    assert (r.status, r.stop_reason) == (lr.status, lr.stop_reason)
    _assert_reconciled(ops, lr, r, le, e)


# --------------------------------------------------------------------------- D-2c


def _sealed_round(*tasks: IntentTask, skip: dict[str, str] | None = None):
    """An accumulator with one received round, settled through the journal, and a store."""
    acc = _RunAccumulator(RUN, ObjectiveSpec("Goal"))
    acc.enable_lineage()
    for task in tasks:
        acc.note_received(task, 1)
    for identifier, reason in (skip or {}).items():
        acc.note_skipped(identifier, 1, reason)
    store = IntentContextStore(RUN, POLICY_1, False)
    return acc, store


def test_d2c_second_seal_appends_zero_for_a_single_not_admitted_skip():
    acc, store = _sealed_round(_task("n1"), skip={"n1": "budget"})
    host = FakeLineageHost()
    assert lineage.seal_round(store, acc, through_round=1, host=host, known_secrets=(),
                              cancelled=False) == 1
    assert lineage.seal_round(store, acc, through_round=1, host=host, known_secrets=(),
                              cancelled=False) == 0
    entry = acc.lineage_entries(1)[0]
    assert (entry.attempt, entry.skip_kind) == (1, SkipKind.NOT_ADMITTED)


def test_d2c_builder_failure_leaves_store_unchanged_and_next_seal_stores_all(monkeypatch):
    tasks = [_task(f"b{n}") for n in range(4)]
    acc, store = _sealed_round(*tasks, skip={t.id: "budget" for t in tasks})
    host = FakeLineageHost()
    calls = {"n": 0}
    original = lineage.build_entry_record

    def flaky(**kwargs):
        calls["n"] += 1
        if calls["n"] == 3:
            raise LineageContractError("builder failure")
        return original(**kwargs)

    monkeypatch.setattr(lineage, "build_entry_record", flaky)
    with pytest.raises(LineageContractError):
        lineage.seal_round(store, acc, through_round=1, host=host, known_secrets=(),
                           cancelled=False)
    assert len(store) == 0
    assert lineage.seal_round(store, acc, through_round=1, host=host, known_secrets=(),
                              cancelled=False) == 4
    assert [(e.entry_seq, e.attempt) for e in acc.lineage_entries(1)] == [
        (0, 1), (1, 1), (2, 1), (3, 1)]


def test_d2c_registration_between_seals_changes_no_identity_and_raises_nothing():
    acc, store = _sealed_round(_task("reg_target"), skip={"reg_target": "budget"})
    host = FakeLineageHost()
    assert lineage.seal_round(store, acc, through_round=1, host=host, known_secrets=(),
                              cancelled=False) == 1
    host.register("reg_target")
    assert lineage.seal_round(store, acc, through_round=1, host=host, known_secrets=(),
                              cancelled=False) == 0
    assert store.check_identity(1, 0, intent_id="reg_target", attempt=1, worker_run_id="",
                                skip_kind=SkipKind.NOT_ADMITTED)


def test_d2c_changed_identity_scalar_of_a_sealed_entry_conflicts():
    acc, store = _sealed_round(_task("cf1"), skip={"cf1": "budget"})
    host = FakeLineageHost()
    lineage.seal_round(store, acc, through_round=1, host=host, known_secrets=(), cancelled=False)
    acc.lineage_journal.entries[0].attempt = 2
    with pytest.raises(IntentContextConflict):
        lineage.seal_round(store, acc, through_round=1, host=host, known_secrets=(),
                           cancelled=False)


def test_d2c_changed_worker_run_id_of_a_sealed_executed_entry_conflicts():
    planner = Planner([_go(_task("wk1")), _done()])
    _result, _events, ops = _run(planner, Worker(), max_rounds=2)
    acc, store = ops.acc, ops.store
    index = acc.lineage_entries(1)[0].summary_index
    acc.summaries[index] = replace(acc.summaries[index], worker_run_id="w-other")
    with pytest.raises(IntentContextConflict):
        lineage.seal_round(store, acc, through_round=1, host=FakeLineageHost(), known_secrets=(),
                           cancelled=False)


def test_d2c_no_direct_skipped_intent_ids_append_remains_in_runtime():
    source = RUNTIME.read_text(encoding="utf-8")
    assert "skipped_intent_ids.append" not in source
    assert source.count("acc.note_skipped(") >= 11


# --------------------------------------------------------------------------- D-3 / D-3b


def test_d3_view_is_delivered_after_the_existing_blocks():
    # Round 1: producer p1 runs with one transaction. Round 2: c2 references p1 and follows a
    # discovery-free path; the ordered variant (depends on a same-round intent) is D-4.
    planner = Planner([
        _go(_task("p1")),
        _go(_task("c2", refs=("p1",))),
        _done(),
    ])
    worker = Worker(transactions={"p1": ("txn-1",)})
    _result, events, ops = _run(planner, worker)
    blocks = worker.kwargs["c2"]["prerequisite_outputs"]
    assert [label for label, _ in blocks] == ["prior_intent:p1"]
    # Expected bytes rendered independently from the round-2 input the engine issued.
    round_input, handoff = ops.inputs[1]
    disclosure = disclose_prior_intent(
        round_input, handoff, expected_run_id=RUN, consumer_round_index=2,
        expected_policy_id=POLICY_1.policy_id, producer_intent_id="p1",
        consumer_profile="general", consumer_has_private_inputs=False,
    )
    assert blocks[0] == render_worker_view(disclosure.view)
    body = json.loads(blocks[0][1])
    assert body["intent_id"] == "p1" and body["pointers"] == [["w-p1", "transaction", "txn-1"]]
    scheduled = next(e for e in events if e.event == SCHEDULED and e.intent_id == "c2")
    assert list(scheduled.data["prior_intent_refs"]) == ["p1"]


def test_d3_merge_prerequisites_keeps_existing_blocks_first():
    existing = (("discovery:d1", "x"),)
    views = (("prior_intent:p1", "{}"),)
    assert merge_prerequisites(existing, views) == (
        ("discovery:d1", "x"), ("prior_intent:p1", "{}"))
    assert merge_prerequisites(existing, ()) == existing


def _added(prereqs, views, boundary="0123456789abcdef") -> int:
    base = _build_worker_user_message("task", boundary=boundary, prerequisite_outputs=prereqs)
    full = _build_worker_user_message(
        "task", boundary=boundary, prerequisite_outputs=merge_prerequisites(prereqs, views),
    )
    return len(full.encode("utf-8")) - len(base.encode("utf-8"))


def test_d3b_wrap_constants_against_the_real_worker_message_builder():
    existing = (("dep1", "upstream output"),)
    ids = [f"{n}" * 64 for n in range(1, 6)]
    body = "v" * 2048
    one = (("prior_intent:" + ids[0], body),)
    five = tuple(("prior_intent:" + item, body) for item in ids)
    assert _added(existing, one) == 2242
    assert _added(existing, five) == 11210
    assert _added((), one) == 2279
    assert _added((), five) == 11247
    small = (("prior_intent:abc", "{}"),)
    assert _added(existing, small) == 135
    assert _added((), small) == 172
    # The module's accounting and the Wave 1 constants agree with the real builder.
    assert lineage_wrap_bytes(one, beside_existing=True) == 2242
    assert lineage_wrap_bytes(five, beside_existing=True) == 11210
    assert lineage_wrap_bytes(one, beside_existing=False) == 2279
    assert lineage_wrap_bytes(five, beside_existing=False) == 11247
    assert lineage_wrap_bytes(small, beside_existing=True) == 135
    assert lineage_wrap_bytes(small, beside_existing=False) == 172
    assert WORKER_VIEW_WRAP_BYTES + 2048 == 2242
    assert MAX_WORKER_VIEW_BUNDLE_BYTES == 11247
    # Escaping changes nothing: a view never contains a fence delimiter.
    assert escape_fence_delimiters(body) == body


# --------------------------------------------------------------------------- D-8


def test_d8_app_adapter_reflects_both_insertion_apis_releases_and_run_secrets():
    transactions = TransactionStore()
    auth = AuthContextStore(
        secret_observer=lambda values: transactions.register_run_secrets(RUN, *values),
        transaction_store=transactions,
    )
    host = _RunLineageHost(auth, transactions, RUN)
    first = host.exclusion_state(RUN)
    assert first.epoch.context_ids == 0 and first.epoch.secrets == 0
    auth.register("plain-ctx-8q", origin=ORIGIN, headers={"X-Api-Key": "k"})
    second = host.exclusion_state(RUN)
    assert second.epoch.context_ids == 1 and second.excluded("label plain-ctx-8q here")
    auth.begin_xss_cookie_login(RUN, ORIGIN, "cred-1")
    cookies = httpx.Cookies()
    cookies.set("SESSIONID", "opaque-cookie-value", domain="bank.example")
    auth.register_xss_cookie_session(
        "xss-ctx-d8", run_id=RUN, origin=ORIGIN, credential_id="cred-1",
        verification_url=ORIGIN + "/me", cookies=cookies,
    )
    third = host.exclusion_state(RUN)
    assert third.epoch.context_ids == 2 and third.excluded("xss-ctx-d8")
    auth.clear()
    released = host.exclusion_state(RUN)
    assert released.context_ids == frozenset({"plain-ctx-8q", "xss-ctx-d8"})
    transactions.register_run_secrets(RUN, "run-secret-value-77")
    secret = host.exclusion_state(RUN)
    assert secret.epoch.secrets > third.epoch.secrets
    assert secret.excluded("contains run-secret-value-77 inside")
    assert not secret.excluded("ordinary text")
    assert host.account_lease_states("other-run", (ORIGIN,)) is None
    assert host.account_lease_states(RUN, (ORIGIN,)) == ()
    assert _RunLineageHost(None, transactions, RUN).account_lease_states(RUN, (ORIGIN,)) is None


def test_d8_lineage_without_host_raises_before_the_first_planner_call():
    planner = Planner([_go(_task("h1"))])
    with pytest.raises(LineageFault) as caught:
        _run(planner, Worker(), host=None)
    assert caught.value.fault is SnapshotFault.EXCLUSION
    assert planner.calls == []


def test_d8_non_empty_accumulator_refuses_lineage():
    acc = _RunAccumulator(RUN, ObjectiveSpec("Goal"))
    acc.skipped_intent_ids.append("old")
    with pytest.raises(LineageContractError, match="resumed state"):
        acc.enable_lineage()


# --------------------------------------------------------------------------- D-9


def _baseline_clean(artifact) -> bool:
    # The two inline copies of 298520b (engine/runtime.py:1871-1882 and :2385-2396).
    return bool(
        artifact
        and artifact.result.stop_reason is StopReason.COMPLETED
        and artifact.result.final_text.strip()
        and not artifact.result.error
        and artifact.summary is not None
        and artifact.summary.stop_reason is StopReason.COMPLETED
        and not artifact.summary.error
        and not artifact.summary.tool_error_count
    )


def test_d9_artifact_clean_agrees_with_the_inline_copies():
    base = Worker().execute_intent(_task("d9"), run_id=RUN, round_index=1)
    variants = [
        None, base,
        replace(base, result=replace(base.result, stop_reason=StopReason.MAX_STEPS)),
        replace(base, result=replace(base.result, final_text="  ")),
        replace(base, result=replace(base.result, error="boom")),
        replace(base, summary=None),
        replace(base, summary=replace(base.summary, stop_reason=StopReason.TIMEOUT)),
        replace(base, summary=replace(base.summary, error="x")),
        replace(base, summary=replace(base.summary, tool_error_count=1)),
    ]
    assert [artifact_clean(v) for v in variants] == [_baseline_clean(v) for v in variants]
    assert [artifact_clean(v) for v in variants] == [
        False, True, False, False, False, False, False, False, False]
    # BUG-15: the depends_on gate drops only the zero-tool-error clause; artifact_clean stays
    # the permission-recovery completion check.
    # The tool-error variant keeps its one OK activity: a recovered producer is ready.
    assert [dependency_unmet_reason(v) for v in variants] == [
        "no_artifact", "", "stopped:max_steps", "no_output", "worker_error", "no_summary",
        "stopped:timeout", "worker_error", ""]
    all_failed = replace(base, summary=replace(
        base.summary, tool_error_count=1,
        tool_activities=(ToolActivitySummary("c0", "http_request", ToolStatus.ERROR),),
    ))
    assert dependency_unmet_reason(all_failed) == "only_tool_errors"
    source = RUNTIME.read_text(encoding="utf-8")
    assert source.count("artifact_clean(acc.worker_artifacts.get(identifier))") == 1
    assert source.count("dependency_unmet_reason(acc.worker_artifacts.get(") == 2


# --------------------------------------------------------------------------- recovery harness


class ArmedHost(FakeLineageHost):
    """Registers `context_id` on the `nth` exclusion-state read after being armed."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.armed: tuple[str, int] | None = None

    def arm(self, context_id: str, nth: int) -> None:
        self.armed = (context_id, self.state_reads + nth)

    def exclusion_state(self, run_id: str):
        if self.armed is not None and self.state_reads + 1 == self.armed[1]:
            self.register(self.armed[0])
            self.armed = None
        return super().exclusion_state(run_id)


def _recovery(tmp_path, decisions, worker, *, host=None, ops=None, on_review=None, fence=None,
              grant: Callable[[], None] | None = None, **constraints: Any):
    """A round whose original gate denies request 0 (invalid_url), then one approved revision."""
    host = host or FakeLineageHost()
    seen: dict[str, Any] = {"gate": [], "recovery": []}

    def original(requests, mapping=None):
        seen["gate"].append((tuple(requests), dict(mapping or {})))
        raise PermissionRequestDenied("invalid_url", 0)

    def revised(requests, commit, details):
        seen["recovery"].append(tuple(requests))
        if on_review is not None:
            on_review(requests)
        return commit(grant or (lambda: None))

    window = PermissionWindow(tmp_path / "permission-window.jsonl")
    result, events, ops = _run(
        Planner(decisions), worker, host=host, ops=ops, window=window, gate=original,
        recovery_gate=revised, fence=fence, **constraints,
    )
    return result, events, ops, seen


def _req(path: str, calls: int = 2) -> dict[str, Any]:
    return {"tool": "http_request", "method": "GET", "url": f"{ORIGIN}{path}?q=1",
            "max_calls": calls}


# --------------------------------------------------------------------------- D-2d


SENTINEL_ONE = "SENTINELONEq"
SENTINEL_TWO = "SENTINELTWOq"
SENTINEL_THREE = "SENTINELTHREEq"


def _d2d_round1() -> PlannerDecision:
    # done1 clean; bad0 not clean; unst1 depends on bad0, so it is recorded and never started.
    return _go(_task("done1"), _task("bad0"), _task("unst1", depends=("bad0",)))


def _d2d_round2(*, shared: bool = False, ghost: bool = False) -> PlannerDecision:
    malformed = _task(f"bad id {SENTINEL_ONE}")
    excluded = _task(f"xid_{SENTINEL_TWO}")
    valid = _task("v2")
    owners: dict[int, tuple[str, ...]] = {
        0: (malformed.id,), 1: (excluded.id,),
        2: (excluded.id, "v2") if shared else ("v2",),
    }
    requests = [_get("/m"), _get("/x"), _get("/v")]
    if ghost:
        owners[3] = (f"ghost_{SENTINEL_THREE}",)
        requests.append(_get("/g"))
    return _go(_task("done1"), _task("unst1"), malformed, excluded, valid,
               requests=requests, owners=owners)


def _d2d(*, cancel: bool = False, shared: bool = False, ghost: bool = False, monkeypatch=None):
    host = FakeLineageHost()
    token = CancellationToken()
    gate_calls: list[tuple] = []

    def on_decide(n, _kwargs):
        if n == 2 and cancel:
            token.cancel("operator")

    def on_start(intent, _kwargs):
        # Registered during round 1, so round 2's issued exclusion state lists it at G0.
        if intent.id == "done1":
            host.register(SENTINEL_TWO)

    def gate(requests, mapping):
        gate_calls.append((tuple(requests), dict(mapping)))
        return True

    planner = Planner([_d2d_round1(), _d2d_round2(shared=shared, ghost=ghost), _done()],
                      on_decide=on_decide)
    worker = Worker(fail_for={"bad0"}, on_start=on_start)
    result, events, ops = _run(planner, worker, host=host, token=token, gate=gate,
                               required_work={"w_done": ("done1",)})
    ops.host = host
    return result, events, ops, gate_calls, worker


def test_d2d_unusable_ids_are_rejected_at_g0_before_the_first_audit():
    result, events, ops, gate_calls, worker = _d2d()
    acc = ops.acc
    round2 = _journal(acc, 2)
    placeholders = [f"lineage:r2:i{n}" for n in range(4)]
    assert [(r[2], r[3], r[4]) for r in round2[:4]] == [
        (p, 0, EntryState.REJECTED_ID) for p in placeholders]
    assert (round2[4][2], round2[4][3], round2[4][4]) == ("v2", 1, EntryState.EXECUTED)
    # No new attempt for the reused IDs and no record for a rejected_id entry.
    assert [r[2] for r in _journal(acc) if r[2] in {"done1", "unst1"}] == ["done1", "unst1"]
    assert [r.intent_id for r in _records(ops, ops.host) if r.round_index == 2] == ["v2"]
    decision2 = [e for e in events if e.event == DECISION][1]
    assert list(decision2.data["intent_ids"]) == [*placeholders, "v2"]
    round2_skips = [s for s in _skips(events) if s[0].startswith("lineage:r2")]
    assert round2_skips == [(p, "input_unavailable") for p in placeholders]
    details = [(w.intent_id, w.detail) for w in result.state.incomplete_work if w.round_index == 2]
    assert details == [
        (placeholders[0], "prior_intent_ref:id_final"),
        (placeholders[1], "prior_intent_ref:id_final"),
        (placeholders[2], "prior_intent_ref:id_malformed"),
        (placeholders[3], "prior_intent_ref:id_excluded"),
    ]
    assert set(placeholders) <= set(result.skipped_intent_ids)
    for sentinel in (SENTINEL_ONE, SENTINEL_TWO):
        assert sentinel not in _host_text(events)
        assert sentinel not in json.dumps(to_jsonable(acc.decisions))
        assert sentinel not in json.dumps(to_jsonable(result.state))
    # The gate sees exactly one request, the valid intent's, at index 0.
    assert gate_calls == [((_get("/v"),), {0: ("v2",)})]
    permission = next(e for e in events if e.event == PERMISSION)
    assert permission.data["request_hash"] == _permission_digest((_get("/v"),))
    assert "required_work_unfinished" not in {w.reason for w in result.state.incomplete_work}
    assert "v2" in worker.started


def test_d2d_immediate_cancellation_records_only_the_public_mapping():
    result, events, ops, gate_calls, _worker = _d2d(cancel=True)
    recorded = ops.acc.decisions[-1]
    assert recorded.intents == ()
    assert dict(recorded.permission_intents) == {
        0: ("lineage:r2:i2",), 1: ("lineage:r2:i3",), 2: ("v2",)}
    assert [r for r in _journal(ops.acc, 2) if r[2] == "v2"] == [
        (2, 4, "v2", 1, EntryState.SKIPPED, SkipKind.NOT_ADMITTED, "cancelled")]
    assert ("v2", "cancelled") in _skips(events)
    assert gate_calls == []
    for sentinel in (SENTINEL_ONE, SENTINEL_TWO):
        assert sentinel not in json.dumps(to_jsonable(recorded))
        assert sentinel not in json.dumps(to_jsonable(result.state))
        assert sentinel not in _host_text(events)


def test_d2d_private_closure_control_and_ghost_owner():
    _result, _events, ops, _gate, _worker = _d2d(cancel=True, shared=True, ghost=True)
    recorded = ops.acc.decisions[-1]
    assert dict(recorded.permission_intents) == {
        0: ("lineage:r2:i2",), 1: ("lineage:r2:i3",), 2: ("lineage:r2:i3", "v2"),
        3: ("lineage:r2:q3:o0",),
    }
    assert SENTINEL_THREE not in json.dumps(to_jsonable(recorded))
    # Without cancellation G1 rejects v2, which it can only know from the private owners.
    result, events, ops, gate_calls, worker = _d2d(shared=True)
    assert "v2" not in worker.started
    detail = [w.detail for w in result.state.incomplete_work if w.intent_id == "v2"]
    assert detail == ["prior_intent_ref:shared_permission_rejected"]
    assert ("v2", "input_unavailable") in _skips(events)
    assert gate_calls == []


def test_d2d_negative_control_submitted_mapping_leaks_the_sentinel(monkeypatch):
    original = lineage.receive_decision

    def leaky(decision, **kwargs):
        working, admission = original(decision, **kwargs)
        return replace(working, permission_intents=decision.permission_intents), admission

    monkeypatch.setattr(lineage, "receive_decision", leaky)
    _result, _events, ops, _gate, _worker = _d2d(cancel=True)
    assert SENTINEL_TWO in json.dumps(to_jsonable(ops.acc.decisions[-1]))


def _comparable(events):
    skip = {EngineEventType.ENGINE_RUN_STARTED.value, EngineEventType.ENGINE_RUN_FINISHED.value}
    return [(e.event, e.round_index, e.intent_id, to_jsonable(e.data))
            for e in events if e.event not in skip]


def test_d2d_valid_only_decision_emits_the_legacy_events():
    def run(mode):
        planner = Planner([_go(_task("v2"), requests=[_get("/v")], owners={0: ("v2",)}), _done()])
        return _run(planner, Worker(), mode=mode, gate=lambda requests, mapping: True)

    legacy, lineage_run = run("legacy"), run(LINEAGE)
    assert _comparable(lineage_run[1]) == _comparable(legacy[1])


# --------------------------------------------------------------------------- D-2e


def test_d2e_main_path_id_excluded_at_g2_keeps_identity_and_uses_the_placeholder():
    host = FakeLineageHost()
    registered_at: list[int] = []
    events_box: list[Any] = []

    def gate(requests, mapping):
        registered_at.append(len(events_box[0]) if events_box else -1)
        host.register("x_targ")
        return True

    def capture(event):
        events_box[0].append(event)

    planner = Planner([
        _go(_task("ax_targ1"), _task("dep1", depends=("ax_targ1",)), _task("ind1"),
            requests=[_get("/a")], owners={0: ("ax_targ1",)}),
        _go(_task("ax_targ1")),
        _done(),
    ])
    worker = Worker()
    events: list[Any] = []
    events_box.append(events)
    ops = RecordingOps()
    engine = ExplorationEngine(planner, worker, lineage_host=host, lineage_ops=ops,
                               permission_gate=gate)
    engine.run(ObjectiveSpec("Goal", constraints=_constraints()), run_id=RUN,
               on_event=events.append)
    placeholder = "lineage:r1:i0"
    entry = next(e for e in ops.acc.lineage_entries(1) if e.entry_seq == 0)
    assert (entry.round_index, entry.entry_seq, entry.intent_id, entry.attempt) == (
        1, 0, "ax_targ1", 1)
    assert entry.id_suppressed and entry.state is EntryState.SKIPPED
    assert entry.skip_kind is SkipKind.NOT_ADMITTED
    assert worker.started == ["ind1"]
    assert (placeholder, "input_unavailable") in _skips(events)
    assert ("dep1", "input_unavailable") in _skips(events)
    assert placeholder in engine_result_skips(events)
    incomplete = {w.intent_id: w.detail for w in ops.acc.incomplete_work if w.round_index == 1}
    assert incomplete[placeholder] == "prior_intent_ref:id_excluded"
    assert incomplete["dep1"] == "prior_intent_ref:dependency_rejected"
    assert "ax_targ1" not in ops.acc.skipped_intent_ids
    assert placeholder in ops.acc.skipped_intent_ids
    tomb = next(r for r in _records(ops, host) if (r.round_index, r.entry_seq) == (1, 0))
    assert tomb.redacted and tomb.card.intent_id == "" and tomb.attempt == 1
    assert tomb.visibility.value == "skipped"
    # Stated limit (R19): the G0 audit precedes the registration and lists the ID; nothing
    # emitted after the registration contains it.
    cut = registered_at[0]
    assert "ax_targ1" in json.dumps(to_jsonable(events[:cut]))
    assert "ax_targ1" not in _host_text(events[cut:])
    # A later proposal of the ID gets its own rejected_id entry; A's entry is unchanged.
    round2 = _journal(ops.acc, 2)
    assert round2 == [(2, 0, "lineage:r2:i0", 0, EntryState.REJECTED_ID, SkipKind.NONE,
                       "input_unavailable")]
    # Second seal: 0 appended, attempt still 1; a third seal after another registration too.
    store, acc = ops.store, ops.acc
    assert lineage.seal_round(store, acc, through_round=2, host=host, known_secrets=(),
                              cancelled=False) == 0
    host.register("another-ctx")
    assert lineage.seal_round(store, acc, through_round=2, host=host, known_secrets=(),
                              cancelled=False) == 0
    assert entry.attempt == 1 and entry.public_id == placeholder


def engine_result_skips(events) -> list[str]:
    return [e.intent_id for e in events if e.event == SKIPPED]


def test_d2e_recovery_path_registration_during_review(tmp_path):
    host = FakeLineageHost()
    decision = _go(
        _task("ax_targ1"), _task("dep1", depends=("ax_targ1",)), _task("ind1"),
        requests=[_req("/a"), _req("/i")], owners={0: ("ax_targ1",), 1: ("ind1",)},
    )
    worker = Worker()
    result, events, ops, seen = _recovery(
        tmp_path, [decision], worker, host=host,
        on_review=lambda _requests: host.register("x_targ"), max_rounds=1,
    )
    entry = next(e for e in ops.acc.lineage_entries(1) if e.entry_seq == 0)
    assert entry.id_suppressed and entry.skip_kind is SkipKind.UNSTARTED and entry.attempt == 1
    assert worker.started == ["ind1"]
    assert ("lineage:r1:i0", "input_unavailable") in _skips(events)
    assert ("dep1", "input_unavailable") in _skips(events)
    # Stated limit (R19): the decision recorded at the recovery entry still holds the ID.
    assert "ax_targ1" in [t.id for t in ops.acc.decisions[0].intents]
    assert len(ops.acc.decisions) == 1
    tomb = next(r for r in _records(ops, host) if (r.round_index, r.entry_seq) == (1, 0))
    assert tomb.redacted and tomb.card.skip_kind is SkipKind.UNSTARTED


# --------------------------------------------------------------------------- D-4


def _assert_bad_ref(result, events, ops, worker, bad: str) -> None:
    assert bad not in worker.started
    assert [s for s in _skips(events) if s[0] == bad] == [(bad, "input_unavailable")]
    assert [w.detail for w in result.state.incomplete_work if w.intent_id == bad] == [
        "prior_intent_ref:unknown"]
    assert [r.intent_id for r in _records(ops)].count(bad) == 1
    assert ops.acc.reserved_intents == 0 and ops.acc.reserved_steps == 0


def test_d4a_unordered_main_path():
    planner = Planner([
        _go(_task("p1")),
        _go(_task("xbad", refs=("nope1",)), _task("yok", refs=("p1",))),
        _done(),
    ])
    worker = Worker()
    result, events, ops = _run(planner, worker)
    _assert_bad_ref(result, events, ops, worker, "xbad")
    assert [label for label, _ in worker.kwargs["yok"]["prerequisite_outputs"]] == [
        "prior_intent:p1"]


def test_d4b_ordered_executor_refs_mixed_with_depends_on():
    planner = Planner([
        _go(_task("p1")),
        _go(_task("z1"), _task("xbad", refs=("nope1",), depends=("z1",)),
            _task("yok", refs=("p1",), depends=("z1",))),
        _done(),
    ])
    worker = Worker()
    result, events, ops = _run(planner, worker)
    _assert_bad_ref(result, events, ops, worker, "xbad")
    labels = [label for label, _ in worker.kwargs["yok"]["prerequisite_outputs"]]
    assert labels == ["z1", "prior_intent:p1"]


def test_d4c_permission_recovery_scheduler(tmp_path):
    decisions = [
        _go(_task("p1")),
        _go(_task("xbad", refs=("nope1",)), _task("yok", refs=("p1",)),
            requests=[_req("/y")], owners={0: ("yok",)}),
    ]
    worker = Worker()
    result, events, ops, seen = _recovery(tmp_path, decisions, worker, max_rounds=2)
    _assert_bad_ref(result, events, ops, worker, "xbad")
    assert [label for label, _ in worker.kwargs["yok"]["prerequisite_outputs"]] == [
        "prior_intent:p1"]
    assert seen["gate"][0][0] == (_req("/y"),)


# --------------------------------------------------------------------------- D-5


def test_d5_closure_before_permission_gate_sees_only_the_surviving_request(tmp_path):
    decision = _go(
        _task("xbad", refs=("nope1",)), _task("wco"), _task("zdep", depends=("xbad",)),
        _task("yown"),
        requests=[_req("/x"), _req("/w"), _req("/y")],
        owners={0: ("xbad",), 1: ("xbad", "wco"), 2: ("yown",)},
    )
    worker = Worker()
    result, events, ops, seen = _recovery(tmp_path, [decision], worker, max_rounds=1)
    assert seen["gate"] == [((_req("/y"),), {0: ("yown",)})]
    permission = next(e for e in events if e.event == PERMISSION)
    assert permission.data["request_hash"] == _permission_digest((_req("/y"),))
    details = {w.intent_id: w.detail for w in result.state.incomplete_work}
    assert details["wco"] == "prior_intent_ref:shared_permission_rejected"
    assert details["zdep"] == "prior_intent_ref:dependency_rejected"
    assert details["xbad"] == "prior_intent_ref:unknown"
    # Narrower-request recovery for Y still works.
    assert seen["recovery"] == [({**_req("/y"), "url": ORIGIN + "/y", "max_calls": 1},)]
    assert worker.started == ["yown"]


# --------------------------------------------------------------------------- D-5b


HTTP_REQUEST = ToolSpec("http_request", "read", {"type": "object"}, lambda args: None,
                        url_params=("url",))
HTTP_SEND = ToolSpec("http_send", "write", {"type": "object"}, lambda args: None,
                     mutating=True, url_params=("url",))
HTTP_PROXY = ToolSpec("http_proxy", "proxy", {"type": "object"}, lambda args: None,
                      mutating=True, url_params=("url",))


def _guard() -> DefaultPolicyGuard:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.example",)), require_http_permissions=True,
    )
    guard.set_worker_intent_resolver(lambda wid: wid[2:] if wid.startswith("w-") else None)
    return guard


def _approval(ref: str, request: dict[str, Any], tool: str | None = None) -> Approval:
    return Approval(ref, tool or request["tool"], request["method"], request["url"],
                    request["max_calls"])


class AppGate:
    """The grant logic of app.permission_gate/grant_all over real guards and a real index:
    a request with exactly one owner is bound to it, every other grant is unbound."""

    def __init__(self, guard, proxy_guard=None, index=None, before=None) -> None:
        self.guard, self.proxy_guard = guard, proxy_guard
        self.index = index if index is not None else _GrantIndex()
        self.before = before
        self.seen: list[tuple] = []
        self.refs: list[str] = []

    def __call__(self, requests, mapping=None):
        self.seen.append((tuple(requests), dict(mapping or {})))
        if self.before is not None:
            self.before()
        proposals = [_approval(f"RUN-{len(self.refs) + n}", r) for n, r in enumerate(requests)]
        self.refs.extend(p.approval_ref for p in proposals)

        def grant_all() -> None:
            commit = self.index.begin_commit()
            for position, approval in enumerate(proposals):
                owners = (mapping or {}).get(position, ())
                bound = owners[0] if len(owners) == 1 else ""
                if approval.tool == "http_request":
                    self.guard.grant_http_permission(approval, intent_id=bound)
                else:
                    self.guard.grant_approval(approval, intent_id=bound)
                self.index.record(commit, requests, position, self.guard, approval.approval_ref)
                if self.proxy_guard is not None and approval.tool == "http_send":
                    self.proxy_guard.grant_approval(
                        replace(approval, tool="http_proxy"), intent_id=bound)
                    self.index.record(
                        commit, requests, position, self.proxy_guard, approval.approval_ref)

        return _ReviewedPermission(grant_all)


def _check_read(guard, url: str, worker: str = "w-ind1"):
    return guard.check(HTTP_REQUEST, {"method": "GET", "url": url}, worker_run_id=worker)


def _d5b_round(*, drop_b: bool = False) -> PlannerDecision:
    # drop_b puts B last so that a per-round intent cap drops it by budget, not by lineage.
    middle = (_task("cdep", depends=("acons",)), _task("ind1"))
    return _go(
        _task("acons", refs=("prodzz",)),
        *((*middle, _task("bco")) if drop_b else (_task("bco"), *middle)),
        requests=[_get("/shared", 3), _get("/own", 2)],
        owners={0: ("acons", "bco"), 1: ("ind1",)},
    )


def test_d5b_precondition_an_unbound_grant_serves_an_unrelated_worker():
    twin = _guard()
    twin.grant_http_permission(_approval("RUN-0", _get("/shared", 3)))
    twin.grant_http_permission(_approval("RUN-1", _get("/own", 2)), intent_id="ind1")
    assert _check_read(twin, ORIGIN + "/shared").allowed


def test_d5b_ii_epoch_change_before_main_g2_fences_the_orphaned_grant():
    host = FakeLineageHost()
    guard = _guard()
    gate = AppGate(guard, before=lambda: host.register("prodzz"))
    decisions: dict[str, Any] = {}

    def on_start(intent, _kwargs):
        if intent.id == "ind1":
            decisions["shared"] = _check_read(guard, ORIGIN + "/shared")
            decisions["has"] = guard.has_available_approval(
                "http_request", "GET", ORIGIN + "/shared", worker_run_id="w-ind1")
            decisions["own"] = _check_read(guard, ORIGIN + "/own")

    planner = Planner([_go(_task("prodzz")), _d5b_round(), _done()])
    worker = Worker(on_start=on_start)
    fenced: list[GrantWithdrawal] = []

    def fence(requests, position):
        withdrawal = gate.index.fence(requests, position)
        fenced.append(withdrawal)
        return withdrawal

    result, events, ops = _run(planner, worker, host=host, gate=gate, fence=fence)
    details = {w.intent_id: w.detail for w in result.state.incomplete_work}
    assert details["acons"] == "prior_intent_ref:producer_redacted"
    assert details["bco"] == "prior_intent_ref:shared_permission_rejected"
    assert details["cdep"] == "prior_intent_ref:dependency_rejected"
    assert worker.started == ["prodzz", "ind1"]
    assert fenced == [GrantWithdrawal(grants=1, max_calls=3, used_calls=0, withdrawn_calls=3)]
    shared = decisions["shared"]
    assert not shared.allowed and shared.rule == "permission"
    assert shared.code == "PERMISSION_NOT_GRANTED"
    assert decisions["has"] is False
    assert decisions["own"].allowed and decisions["own"].approval_remaining == 1
    skip_a = next(e for e in events if e.event == SKIPPED and e.intent_id == "acons")
    assert [list(row) for row in skip_a.data["permission_fenced"]] == [[0, 3, 0]]
    assert all("permission_fenced" not in e.data for e in events
               if e.event == SKIPPED and e.intent_id != "acons")
    effective = ops.acc.decisions[1]
    assert [t.id for t in effective.intents] == ["ind1"]


def test_d5b_ii_negative_control_without_a_fence_the_guard_still_allows():
    host = FakeLineageHost()
    guard = _guard()
    gate = AppGate(guard, before=lambda: host.register("prodzz"))
    seen: dict[str, Any] = {}

    def on_start(intent, _kwargs):
        if intent.id == "ind1":
            seen["shared"] = _check_read(guard, ORIGIN + "/shared")

    planner = Planner([_go(_task("prodzz")), _d5b_round(), _done()])
    _run(planner, Worker(on_start=on_start), host=host, gate=gate,
         fence=lambda requests, position: NO_WITHDRAWAL)
    assert seen["shared"].allowed


def test_d5b_i_budget_drop_is_baseline_nothing_fenced():
    host = FakeLineageHost()
    guard = _guard()
    gate = AppGate(guard)
    fenced: list[Any] = []
    planner = Planner([_go(_task("prodzz")), _d5b_round(drop_b=True), _done()])
    worker = Worker()
    result, events, ops = _run(
        planner, worker, host=host, gate=gate, max_intents_per_round=3,
        fence=lambda requests, position: fenced.append(position) or NO_WITHDRAWAL,
    )
    assert "acons" in worker.started and "bco" not in worker.started
    assert ("bco", "budget") in _skips(events)
    assert fenced == []
    assert not [w for w in result.state.incomplete_work if w.detail.startswith("prior_intent")]
    assert _check_read(guard, ORIGIN + "/shared").allowed


def test_d5b_iii_recovery_commit_time_step_fences_before_any_wave(tmp_path):
    host = FakeLineageHost()
    guard = _guard()
    index = _GrantIndex()
    reviewed = AppGate(guard, index=index)
    fenced: list[GrantWithdrawal] = []
    checks: dict[str, Any] = {}

    def fence(requests, position):
        withdrawal = index.fence(requests, position)
        fenced.append(withdrawal)
        return withdrawal

    def on_review(requests):
        host.register("prodzz")
        # Stage the reviewed batch; the commit grants it unbound, as app.py does.
        reviewed.seen.append((tuple(requests), {}))

    def on_start(intent, _kwargs):
        if intent.id == "ind1":
            checks["shared"] = _check_read(guard, ORIGIN + "/shared")
            checks["own"] = _check_read(guard, ORIGIN + "/own")

    round2 = _go(
        _task("acons", refs=("prodzz",)), _task("bco"), _task("cdep", depends=("acons",)),
        _task("ind1"),
        requests=[_req("/shared", 3), _get("/own", 2)],
        owners={0: ("acons", "bco"), 1: ("ind1",)},
    )

    worker = Worker(on_start=on_start)
    result, events, ops, seen = _recovery(
        tmp_path, [_go(_task("prodzz")), round2], worker, host=host, fence=fence,
        on_review=on_review, grant=lambda: _commit_last(reviewed), max_rounds=2,
    )
    details = {w.intent_id: w.detail for w in result.state.incomplete_work}
    assert details["acons"] == "prior_intent_ref:producer_redacted"
    assert details["bco"] == "prior_intent_ref:shared_permission_rejected"
    assert details["cdep"] == "prior_intent_ref:dependency_rejected"
    assert len(ops.acc.decisions) == 2
    kinds = {e.intent_id: e.skip_kind for e in ops.acc.lineage_entries(2)}
    assert kinds["acons"] is kinds["bco"] is kinds["cdep"] is SkipKind.UNSTARTED
    assert fenced and fenced[0].used_calls == 0 and fenced[0].withdrawn_calls == 1
    assert worker.started == ["prodzz", "ind1"]
    assert not checks["shared"].allowed and checks["shared"].code == "PERMISSION_NOT_GRANTED"
    assert checks["own"].allowed


def _commit_last(gate: AppGate) -> None:
    """Commit the grant the reviewed gate staged for the last batch it saw."""
    requests, mapping = gate.seen[-1]
    gate.seen.pop()
    reviewed = AppGate.__call__(gate, requests, mapping)
    reviewed.grant()


def test_d5b_v_mutating_grant_fence_withdraws_run_and_proxy_entries():
    guard, proxy = _guard(), _guard()
    index = _GrantIndex()
    post = {"tool": "http_send", "method": "POST", "url": ORIGIN + "/write", "max_calls": 2}
    gate = AppGate(guard, proxy, index)
    gate((post,), {0: ("acons", "bco")}).grant()
    arguments = {"method": "POST", "url": ORIGIN + "/write"}
    assert guard.check(HTTP_SEND, arguments, worker_run_id="w-ind1").allowed
    withdrawal = index.fence((post,), 0)
    assert withdrawal == GrantWithdrawal(grants=2, max_calls=4, used_calls=1, withdrawn_calls=3)
    denied = guard.check(HTTP_SEND, arguments, worker_run_id="w-ind1")
    assert (denied.allowed, denied.code) == (False, "PERMISSION_NOT_GRANTED")
    assert not guard.has_available_approval("http_send", "POST", ORIGIN + "/write")
    assert not proxy._ledger.has_available("http_proxy", "POST", ORIGIN + "/write")
    proxied = proxy.check(HTTP_PROXY, arguments, worker_run_id="w-ind1")
    assert not proxied.allowed
    # A second fence of the same request finds nothing live.
    assert index.fence((post,), 0) == NO_WITHDRAWAL
    # With require_http_permissions off the ledger gives its existing no-record denial.
    open_guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.example",)))
    open_guard.grant_approval(_approval("RUN-9", post))
    open_guard.revoke_permission("RUN-9")
    missing = open_guard.check(HTTP_SEND, arguments)
    assert (missing.allowed, missing.code) == (False, "APPROVAL_RECORD_MISSING")


def test_grant_index_fences_the_most_recent_commit_only():
    guard = _guard()
    index = _GrantIndex()
    request = _get("/r", 2)
    first = AppGate(guard, index=index)
    first((request,), {}).grant()
    first((request,), {}).grant()
    assert index.fence((request,), 0) == GrantWithdrawal(1, 2, 0, 2)
    assert _check_read(guard, ORIGIN + "/r").allowed      # the older commit is untouched
    assert index.fence((dict(request, max_calls=9),), 0) == NO_WITHDRAWAL
    assert _GrantIndex.batch_key((request,)) == _GrantIndex.batch_key(({**request},))


def test_revoke_unknown_or_configured_is_a_no_op():
    configured = Approval("CFG-1", "http_send", "POST", ORIGIN + "/c", 1)
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("bank.example",),
                                            approvals=(configured,)))
    assert guard.revoke_permission("nope") == (0, 0)
    assert guard._ledger.revoke("CFG-1") == (0, 0)
    assert guard.check(HTTP_SEND, {"method": "POST", "url": ORIGIN + "/c"}).allowed


# --------------------------------------------------------------------------- D-5b (vi), (vii)


class Park:
    def __init__(self) -> None:
        self.parked = threading.Event()
        self.release = threading.Event()

    def wait(self) -> None:
        self.parked.set()
        assert self.release.wait(5)


def _baseline_consume(self, matching):
    # The 298520b body of DefaultPolicyGuard._consume_read_permission (no liveness test).
    from datetime import datetime

    from base_harness.types import PolicyDecision
    with self._permission_lock:
        if any(item.expires_at for item in matching):
            now = self._clock()
            matching = tuple(
                item for item in matching
                if not item.expires_at or datetime.fromisoformat(item.expires_at) > now)
        for item in matching:
            used = self._permission_used.get(item.approval_ref, 0)
            if used < item.max_calls:
                used += 1
                self._permission_used[item.approval_ref] = used
                return PolicyDecision.allow(approval_ref=item.approval_ref,
                                            approval_remaining=max(0, item.max_calls - used))
        return PolicyDecision.deny("permission", "exhausted", "PERMISSION_BUDGET_EXHAUSTED")


def _parked_read(guard, *, ref: str, fence: bool, baseline: bool = False):
    park = Park()
    original = type(guard)._consume_read_permission if not baseline else _baseline_consume

    def wrapper(matching):
        if ref in {item.approval_ref for item in matching}:
            park.wait()
        return original(guard, matching)

    guard._consume_read_permission = wrapper
    box: dict[str, Any] = {}
    thread = threading.Thread(target=lambda: box.setdefault(
        "decision", _check_read(guard, ORIGIN + "/shared")))
    assert guard._permission_used.get(ref, 0) == 0
    thread.start()
    assert park.parked.wait(5)
    # Independent allow control while the other check is parked.
    own = guard.check(HTTP_REQUEST, {"method": "GET", "url": ORIGIN + "/own"},
                      worker_run_id="w-ind1")
    withdrawal = guard.revoke_permission(ref) if fence else None
    used_at_fence = guard._permission_used.get(ref, 0)
    park.release.set()
    thread.join(5)
    return box["decision"], withdrawal, used_at_fence, own


def _read_guard(max_calls: int = 3) -> DefaultPolicyGuard:
    guard = _guard()
    guard.grant_http_permission(_approval("RUN-0", _get("/shared", max_calls)))
    guard.grant_http_permission(_approval("RUN-1", _get("/own", 2)), intent_id="ind1")
    return guard


def test_d5b_vi_in_flight_read_check_is_refused_after_the_fence():
    guard = _read_guard()
    decision, withdrawal, used_at_fence, own = _parked_read(guard, ref="RUN-0", fence=True)
    assert withdrawal == (3, 0)
    assert used_at_fence == 0
    assert (decision.allowed, decision.rule, decision.code) == (
        False, "permission", "PERMISSION_NOT_GRANTED")
    assert not decision.approval_ref and decision.approval_remaining is None
    assert guard._permission_used.get("RUN-0", 0) == 0
    assert own.allowed and own.approval_remaining == 1
    after = guard.check(HTTP_REQUEST, {"method": "GET", "url": ORIGIN + "/own"},
                        worker_run_id="w-ind1")
    assert after.allowed and after.approval_remaining == 0


def test_d5b_vi_ordering_controls():
    guard = _read_guard()
    decision, _w, _u, _own = _parked_read(guard, ref="RUN-0", fence=False)
    assert decision.allowed and guard._permission_used["RUN-0"] == 1
    # A spend completed before the fence is reported and not undone.
    guard = _read_guard()
    assert _check_read(guard, ORIGIN + "/shared").allowed
    assert guard.revoke_permission("RUN-0") == (3, 1)
    assert guard._permission_used["RUN-0"] == 1
    index = _GrantIndex()
    guard = _guard()
    gate = AppGate(guard, index=index)
    gate((_get("/shared", 3),), {}).grant()
    assert _check_read(guard, ORIGIN + "/shared").allowed
    assert index.fence((_get("/shared", 3),), 0) == GrantWithdrawal(1, 3, 1, 2)


def test_d5b_vi_negative_control_baseline_spend_allows_after_the_fence():
    guard = _read_guard()
    decision, withdrawal, used_at_fence, _own = _parked_read(
        guard, ref="RUN-0", fence=True, baseline=True)
    assert withdrawal == (3, 0) and used_at_fence == 0
    assert decision.allowed and guard._permission_used["RUN-0"] == 1


class ParkingLock:
    """Proxy for a ledger lock: parks one thread (the checking one) before acquiring."""

    def __init__(self, lock, park: Park) -> None:
        self._lock, self._park, self.thread = lock, park, None

    def __enter__(self):
        if threading.current_thread() is self.thread:
            self.thread = None
            self._park.wait()
        return self._lock.__enter__()

    def __exit__(self, *exc):
        return self._lock.__exit__(*exc)


def _baseline_ledger_check(ledger, spec, arguments, *, allowed_refs=None):
    # The 298520b spending loop of ApprovalLedger.check (no liveness test), same matching.
    from datetime import datetime

    from base_harness.policy.approvals import approval_url_matches, normalize_url
    from base_harness.types import PolicyDecision
    method = str(arguments.get("method", "")).upper()
    url = normalize_url(arguments["url"])
    matches = [a for a in ledger._approvals
               if (allowed_refs is None or a.approval_ref in allowed_refs)
               and a.tool == spec.name and a.method == method
               and approval_url_matches(a.url, url)]
    if not matches:
        return PolicyDecision.deny("approval", "missing", "APPROVAL_RECORD_MISSING")
    with ledger._lock:
        now = ledger._clock()
        for approval in matches:
            if approval.expires_at and datetime.fromisoformat(approval.expires_at) <= now:
                continue
            used = ledger._used.get(approval.approval_ref, 0)
            if used < approval.max_calls:
                ledger._used[approval.approval_ref] = used + 1
                return PolicyDecision.allow(approval_ref=approval.approval_ref,
                                            approval_remaining=approval.max_calls - used - 1)
        return PolicyDecision.deny("approval", "x", "PERMISSION_BUDGET_EXHAUSTED")


def _parked_write(ledger: ApprovalLedger, spec: ToolSpec, *, ref: str, revoke, baseline=False):
    park = Park()
    proxy = ParkingLock(ledger._lock, park)
    arguments = {"method": "POST", "url": ORIGIN + "/write"}
    box: dict[str, Any] = {}

    def run():
        proxy.thread = threading.current_thread()
        if baseline:
            box["decision"] = _baseline_ledger_check(ledger, spec, arguments)
        else:
            box["decision"] = ledger.check(spec, arguments)

    ledger._lock = proxy
    thread = threading.Thread(target=run)
    thread.start()
    assert park.parked.wait(5)
    withdrawal = revoke() if revoke is not None else None
    park.release.set()
    thread.join(5)
    ledger._lock = proxy._lock
    return box["decision"], withdrawal


def test_d5b_vii_in_flight_mutating_checks_on_run_and_proxy_ledgers():
    post = {"tool": "http_send", "method": "POST", "url": ORIGIN + "/write", "max_calls": 2}
    guard, proxy = _guard(), _guard()
    index = _GrantIndex()
    AppGate(guard, proxy, index)((post,), {0: ("acons", "bco")}).grant()
    holder: dict[str, Any] = {}

    def fence():
        holder["w"] = index.fence((post,), 0)
        return holder["w"]

    # Run guard's ledger, parked with the ref in `matches`; the fence withdraws both guards.
    decision, _ = _parked_write(guard._ledger, HTTP_SEND, ref="RUN-0", revoke=fence)
    assert (decision.allowed, decision.code) == (False, "APPROVAL_RECORD_MISSING")
    assert holder["w"] == GrantWithdrawal(grants=2, max_calls=4, used_calls=0, withdrawn_calls=4)
    assert guard._ledger._used.get("RUN-0", 0) == 0
    assert not guard._ledger.has_available("http_send", "POST", ORIGIN + "/write")
    # The real proxy case: the derived http_proxy entry, parked the same way.
    proxy2 = _guard()
    proxy2.grant_approval(Approval("RUN-P", "http_proxy", "POST", ORIGIN + "/write", 2))
    decision, withdrawal = _parked_write(
        proxy2._ledger, HTTP_PROXY, ref="RUN-P",
        revoke=lambda: proxy2.revoke_permission("RUN-P"))
    assert (decision.allowed, decision.code) == (False, "APPROVAL_RECORD_MISSING")
    assert withdrawal == (2, 0) and proxy2._ledger._used.get("RUN-P", 0) == 0


def test_d5b_vii_ordering_and_negative_controls():
    guard = _guard()
    guard.grant_approval(Approval("RUN-W", "http_send", "POST", ORIGIN + "/write", 2))
    decision, _ = _parked_write(guard._ledger, HTTP_SEND, ref="RUN-W", revoke=None)
    assert decision.allowed and guard._ledger._used["RUN-W"] == 1
    assert guard.revoke_permission("RUN-W") == (2, 1)
    # Baseline spend: allowed after the fence, counter 1 against a reported usage of 0.
    guard = _guard()
    guard.grant_approval(Approval("RUN-B", "http_send", "POST", ORIGIN + "/write", 2))
    decision, withdrawal = _parked_write(
        guard._ledger, HTTP_SEND, ref="RUN-B",
        revoke=lambda: guard.revoke_permission("RUN-B"), baseline=True)
    assert withdrawal == (2, 0)
    assert decision.allowed and guard._ledger._used["RUN-B"] == 1


# --------------------------------------------------------------------------- D-5c


def _d5c(tmp_path, *, register: bool, variant: str = "full", monkeypatch=None):
    host = ArmedHost()
    renders: list[str] = []
    original_render = lineage.render_worker_view

    def counting(view, **kwargs):
        renders.append(view.intent_id)
        return original_render(view, **kwargs)

    monkeypatch.setattr(lineage, "render_worker_view", counting)
    if variant in {"own_batch", "no_per_intent"}:
        def recheck(self, items, host_):
            state = host_.exclusion_state(self.run_id)
            failures = []
            if state.epoch != self.round_input.exclusion.epoch:
                self._reissue(state, host_)
                for item in items:
                    if item.id in self.removed:
                        continue
                    codes = self.check(item.id)
                    if codes:
                        failures.append(self._rejection(item.id, codes, "g2"))
            if variant == "own_batch":
                for item in items:
                    if item.id in self.removed or any(
                            f.intent_index == self.index_of[item.id] for f in failures):
                        continue
                    if self.checked[item.id].epoch != state.epoch:
                        codes = self.check(item.id)
                        if codes:
                            failures.append(self._rejection(item.id, codes, "g2"))
            self.gate_epoch = state.epoch
            added = self.reject(failures, stage="g2")
            return tuple(i for i in items if i.id not in self.removed), added

        monkeypatch.setattr(RoundAdmission, "recheck_batch", recheck)

    def on_review(_requests):
        if register:
            # Commit-time step reads once, then wave 1's G2: register at wave 1's read.
            host.arm("ctx9", 2)

    round1 = _go(_task("rprod"), _task("r2_ctx9x"))
    round2 = _go(
        _task("pfirst"), _task("qref", refs=("rprod",), depends=("pfirst",)),
        _task("q2ref", refs=("r2_ctx9x",), depends=("pfirst",)),
        requests=[_req("/p"), _req("/q"), _req("/q2")],
        owners={0: ("pfirst",), 1: ("qref",), 2: ("q2ref",)},
    )
    worker = Worker(transactions={"rprod": ("ptr-ctx9", "txn-keep")})
    ops = RecordingOps()
    result, events, ops, _seen = _recovery(
        tmp_path, [round1, round2], worker, host=host, ops=ops, on_review=on_review,
        max_rounds=2,
    )
    return result, events, ops, worker, renders, host


def _expected_view(ops, *, registered: bool) -> tuple[str, str]:
    """The R block rendered independently from a fresh store under E0 or E1."""
    acc = ops.acc
    entry = next(e for e in acc.lineage_entries(1) if e.intent_id == "rprod")
    summary = acc.summaries[entry.summary_index]
    record = build_entry_record(
        root_run_id=RUN, round_index=1, entry_seq=entry.entry_seq, attempt=1, task=entry.task,
        skip_kind=SkipKind.NONE, reason_code="", summary=summary,
        artifact=acc.worker_artifacts["rprod"], vulnerabilities=(),
        assurance_policy_present=False,
    )
    host = FakeLineageHost(context_ids=("ctx9",) if registered else ())
    state = host.exclusion_state(RUN)
    projected = reproject(record, state)
    store = IntentContextStore(RUN, POLICY_1, False)
    store.append_sealed((projected,), state.epoch, sealed_workers=(record.worker_run_id,))
    round_input = store.issue_round_input(for_round=2, exclusion=state, accounts=None)
    from base_harness.intent_context import freeze_handoff
    handoff = freeze_handoff(round_input, run_id=RUN, round_index=2,
                             policy_id=POLICY_1.policy_id, assurance_policy_present=False,
                             journal_membership=round_input.membership, exclusion=state)
    view = disclose_prior_intent(
        round_input, handoff, expected_run_id=RUN, consumer_round_index=2,
        expected_policy_id=POLICY_1.policy_id, producer_intent_id="rprod",
        consumer_profile="general", consumer_has_private_inputs=False).view
    return render_worker_view(view)


@pytest.mark.parametrize("variant", ["full", "own_batch"])
def test_d5c_second_wave_delivers_the_e1_view_by_the_per_intent_rule(
    tmp_path, monkeypatch, variant,
):
    result, events, ops, worker, renders, host = _d5c(
        tmp_path, register=True, variant=variant, monkeypatch=monkeypatch)
    assert worker.started == ["rprod", "r2_ctx9x", "pfirst", "qref"]
    delivered = dict(worker.kwargs["qref"]["prerequisite_outputs"])
    e1 = _expected_view(ops, registered=True)
    e0 = _expected_view(ops, registered=False)
    assert e0 != e1
    assert delivered["prior_intent:rprod"] == e1[1]
    assert json.loads(e1[1])["pointers_omitted"]["transaction"] == json.loads(
        e0[1])["pointers_omitted"]["transaction"] + 1
    assert "ctx9" not in json.dumps(worker.kwargs["qref"]["prerequisite_outputs"])
    assert "prior_intent:rprod" not in json.dumps(worker.kwargs["pfirst"].get(
        "prerequisite_outputs", ()))
    details = {w.intent_id: w.detail for w in result.state.incomplete_work}
    assert details["q2ref"] == "prior_intent_ref:producer_redacted"
    admission = ops.admissions[-1]
    assert admission.checked["qref"].epoch == host.exclusion_state(RUN).epoch


def test_d5c_third_variant_mark_dispatched_refuses_a_stale_block(tmp_path, monkeypatch):
    result, events, ops, worker, _renders, _host = _d5c(
        tmp_path, register=True, variant="no_per_intent", monkeypatch=monkeypatch)
    assert worker.started == ["rprod", "r2_ctx9x", "pfirst"]
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR)
    assert result.error == "intent lineage context unavailable: exclusion"


def test_d5c_control_no_registration_delivers_e0_and_renders_once(tmp_path, monkeypatch):
    result, events, ops, worker, renders, _host = _d5c(
        tmp_path, register=False, monkeypatch=monkeypatch)
    assert worker.started == ["rprod", "r2_ctx9x", "pfirst", "qref", "q2ref"]
    delivered = dict(worker.kwargs["qref"]["prerequisite_outputs"])
    assert delivered["prior_intent:rprod"] == _expected_view(ops, registered=False)[1]
    assert renders.count("rprod") == 1 and renders.count("r2_ctx9x") == 1


# --------------------------------------------------------------------------- D-6


def test_d6_g1_rejects_everything_twice_then_incomplete_completion():
    planner = Planner([
        _go(_task("ra", refs=("nope1",))),
        _go(_task("rb", refs=("nope2",))),
        _go(_task("never")),
    ])
    worker = Worker()
    result, events, ops = _run(planner, worker, max_rounds=5)
    assert len(planner.calls) == 2
    assert [d.intents for d in ops.acc.decisions] == [(), ()]
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED)
    assert result.settlement is not None
    assert worker.started == []


def test_d6_g1_rejected_only_then_next_round_runs():
    planner = Planner([_go(_task("ra", refs=("nope1",))), _go(_task("ok1")), _done()])
    worker = Worker()
    result, _events, ops = _run(planner, worker)
    assert worker.started == ["ok1"]
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED


def test_d6_main_path_g2_rejects_every_fitted_intent_is_not_a_budget_stop():
    host = FakeLineageHost()
    planner = Planner([
        _go(_task("prodzz")),
        _go(_task("acons", refs=("prodzz",)), requests=[_get("/a")], owners={0: ("acons",)}),
        _go(_task("ok2")),
        _done(),
    ])
    gate = AppGate(_guard(), before=lambda: host.register("prodzz"))
    worker = Worker()
    result, events, ops = _run(planner, worker, host=host, gate=gate, max_rounds=4)
    assert worker.started == ["prodzz", "ok2"]
    assert ops.acc.decisions[1].intents == ()
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED


def test_d6_recovery_wave_fully_rejected_records_no_extra_decision(tmp_path):
    host = FakeLineageHost()
    decisions = [
        _go(_task("prodzz")),
        _go(_task("acons", refs=("prodzz",)), requests=[_req("/a")], owners={0: ("acons",)}),
    ]
    worker = Worker()
    result, events, ops, _seen = _recovery(
        tmp_path, decisions, worker, host=host,
        on_review=lambda _r: host.register("prodzz"), max_rounds=2,
    )
    assert worker.started == ["prodzz"]
    assert len(ops.acc.decisions) == 2
    assert (result.stop_reason, result.error) == (EngineStopReason.MAX_ROUNDS,
                                                  "original work unfinished")


# --------------------------------------------------------------------------- D-7


def test_d7_legacy_run_with_refs_gives_one_lineage_disabled_skip():
    planner = Planner([_go(_task("lref", refs=("p0",)), _task("lok")), _done()])
    worker = Worker()
    result, events, ops = _run(planner, worker, mode="legacy")
    assert [s for s in _skips(events) if s[0] == "lref"] == [("lref", "input_unavailable")]
    assert [w.detail for w in result.state.incomplete_work if w.intent_id == "lref"] == [
        "prior_intent_ref:lineage_disabled"]
    assert worker.started == ["lok"]


def test_d7_handoff_policy_fault_ends_before_the_planner_call():
    planner = Planner([_go(_task("x1"))])
    worker = Worker()
    events: list[Any] = []
    engine = ExplorationEngine(
        planner, worker, lineage_host=FakeLineageHost(),
        lineage_policy=build_policy([("general", "general")]),
    )
    result = engine.run(ObjectiveSpec("Goal", constraints=_constraints()), run_id=RUN,
                        on_event=events.append)
    assert planner.calls == [] and worker.started == []
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR)
    assert result.error == "intent lineage context unavailable: policy"


def test_d7_handoff_membership_fault_from_an_altered_journal_entry():
    class AlteringOps(RecordingOps):
        def seal_round(self, store, journal, **kwargs):
            appended = super().seal_round(store, journal, **kwargs)
            if kwargs["through_round"] == 1:
                journal.lineage_journal.entries[0].attempt = 7
            return appended

    planner = Planner([_go(_task("m1")), _go(_task("m2"))])
    worker = Worker()
    result, _events, _ops = _run(planner, worker, ops=AlteringOps())
    assert len(planner.calls) == 1 and worker.started == ["m1"]
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR)
    assert result.error.startswith("intent lineage context unavailable: membership")


def test_d7_missing_input_is_reported_as_missing():
    with pytest.raises(LineageFault) as caught:
        require_round_input(None, None, expected_run_id=RUN, round_index=1,
                            expected_policy_id=POLICY_1.policy_id)
    assert caught.value.fault is SnapshotFault.MISSING


def test_d7_lineage_fault_at_g2_stops_dispatch_with_the_fixed_text():
    class ForeignAtG2(FakeLineageHost):
        def exclusion_state(self, run_id):
            state = super().exclusion_state(run_id)
            return FakeLineageHost("other-run").exclusion_state("other-run") \
                if self.state_reads == 3 else state

    planner = Planner([_go(_task("g2a"), _task("g2b"))])
    worker = Worker()
    result, events, ops = _run(planner, worker, host=ForeignAtG2())
    assert worker.started == []
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.FAILED, EngineStopReason.PLANNER_ERROR)
    assert result.error == "intent lineage context unavailable: exclusion"
    assert sorted(s[0] for s in _skips(events)) == ["g2a", "g2b"]
    assert all(e.state is EntryState.SKIPPED for e in ops.acc.lineage_entries(1))


# --------------------------------------------------------------------------- Wave 2 review fixes


def test_w2r1_g0_rejected_parent_rejects_the_dependent_at_g1_before_the_gate():
    host = FakeLineageHost()
    host.register("xparq")
    gate_calls: list[tuple] = []

    def gate(requests, mapping):
        gate_calls.append((tuple(requests), dict(mapping)))
        return True

    parent = _task("pa_xparq")
    planner = Planner([
        _go(parent, _task("kid1", depends=(parent.id,)), _task("cown1"), _task("ind1"),
            requests=[_get("/kid"), _get("/own")],
            owners={0: ("kid1", "cown1"), 1: ("ind1",)}),
        _done(),
    ])
    worker = Worker()
    result, events, ops = _run(planner, worker, host=host, gate=gate)
    # The child and its permission co-owner are rejected at G1; their request never reaches
    # the reviewer; the independent control runs.
    assert gate_calls == [((_get("/own"),), {0: ("ind1",)})]
    assert worker.started == ["ind1"]
    details = {w.intent_id: w.detail for w in result.state.incomplete_work if w.round_index == 1}
    assert details["lineage:r1:i0"] == "prior_intent_ref:id_excluded"
    assert details["kid1"] == "prior_intent_ref:dependency_rejected"
    assert details["cown1"] == "prior_intent_ref:shared_permission_rejected"
    assert ("kid1", "input_unavailable") in _skips(events)
    assert ("cown1", "input_unavailable") in _skips(events)
    assert "ind1" not in details
    recorded = ops.acc.decisions[0]
    assert [t.id for t in recorded.intents] == ["ind1"]
    assert "xparq" not in json.dumps(to_jsonable(recorded))
    assert "xparq" not in _host_text(events)


def test_w2r1_duplicate_of_a_usable_receipt_is_not_a_dependency_seed():
    planner = Planner([
        _go(_task("dup1"), _task("dup1"), _task("kid2", depends=("dup1",))),
        _done(),
    ])
    worker = Worker()
    result, events, ops = _run(planner, worker)
    assert ops.admissions[0].rejected_seeds == frozenset()
    assert worker.started == ["dup1", "kid2"]
    details = {w.intent_id: w.detail for w in result.state.incomplete_work if w.round_index == 1}
    assert details == {"lineage:r1:i1": "prior_intent_ref:id_malformed"}


def test_w2r2_id_excluded_at_g1_by_the_live_adapter_uses_the_placeholder():
    transactions = TransactionStore()
    host = _RunLineageHost(None, transactions, RUN)
    marker = "INERTMARKERq7"
    target = f"m_{marker}"
    events: list[Any] = []
    cut: list[int] = []

    def on_event(event):
        events.append(event)
        if event.event == DECISION and not cut:
            # The first PLANNER_DECISION (after G0, before G1) registers the inert marker.
            transactions.register_run_secrets(RUN, marker)
            cut.append(len(events))

    planner = Planner([
        _go(_task(target), _task("dep1", depends=(target,)), _task("ind1")),
        _done(),
    ])
    worker = Worker()
    ops = RecordingOps()
    engine = ExplorationEngine(planner, worker, lineage_host=host, lineage_ops=ops)
    result = engine.run(ObjectiveSpec("Goal", constraints=_constraints()), run_id=RUN,
                        on_event=on_event)
    placeholder = "lineage:r1:i0"
    assert worker.started == ["ind1"]
    entry = next(e for e in ops.acc.lineage_entries(1) if e.entry_seq == 0)
    assert (entry.intent_id, entry.attempt, entry.id_suppressed) == (target, 1, True)
    assert entry.state is EntryState.SKIPPED
    assert (placeholder, "input_unavailable") in _skips(events)
    details = {w.intent_id: w.detail for w in result.state.incomplete_work if w.round_index == 1}
    assert details[placeholder] == "prior_intent_ref:id_excluded"
    assert details["dep1"] == "prior_intent_ref:dependency_rejected"
    assert placeholder in result.skipped_intent_ids
    # Stated limit: the decision event was valid when emitted; nothing after it has the marker.
    assert marker in _host_text(events[:cut[0]])
    assert marker not in _host_text(events[cut[0]:])
    assert marker not in json.dumps(to_jsonable(result.state))
    assert target not in result.skipped_intent_ids


def test_w2r3_budget_clamp_event_carries_no_id_suppressed_at_g2():
    host = FakeLineageHost()
    events: list[Any] = []
    cut: list[int] = []

    def gate(requests, mapping):
        cut.append(len(events))
        host.register("cx_targ")
        return True

    target = _task("cx_targ1", steps=40)
    planner = Planner([
        _go(_task("ind1"), target, _task("drp1"),
            requests=[_get("/c")], owners={0: (target.id,)}),
        _done(),
    ])
    worker = Worker()
    ops = RecordingOps()
    engine = ExplorationEngine(planner, worker, lineage_host=host, lineage_ops=ops,
                               permission_gate=gate)
    engine.run(
        ObjectiveSpec("Goal", constraints=_constraints(max_total_steps=20,
                                                       max_intents_per_round=2)),
        run_id=RUN, on_event=events.append,
    )
    # Before G2 the fit clamps the target and drops drp1 by count.
    adjusted = [e for e in events if e.event == EngineEventType.PLANNER_DECISION_ADJUSTED.value]
    assert len(adjusted) == 1
    data = adjusted[0].data
    assert list(data["clamps"]) == [] and list(data["clamped_ids"]) == []
    assert list(data["kept_ids"]) == ["ind1"] and list(data["dropped_ids"]) == ["drp1"]
    assert [item["id"] for item in data["effective_intents"]] == ["ind1"]
    assert worker.started == ["ind1"]
    assert ("lineage:r1:i1", "input_unavailable") in _skips(events)
    # Every field of every event after the registration.
    assert cut and "cx_targ" in _host_text(events[:cut[0]])
    assert "cx_targ" not in _host_text(events[cut[0]:])


def test_w2r3_control_clamp_without_registration_is_reported():
    target = _task("cx_targ1", steps=40)
    planner = Planner([_go(_task("ind1"), target), _done()])
    _result, events, _ops = _run(planner, Worker(), max_total_steps=20)
    adjusted = [e for e in events if e.event == EngineEventType.PLANNER_DECISION_ADJUSTED.value]
    assert [c["intent_id"] for c in adjusted[0].data["clamps"]] == ["cx_targ1"]
    assert list(adjusted[0].data["clamped_ids"]) == ["cx_targ1"]


def test_w2r4_binding_outlives_the_mutating_approval_during_revocation(monkeypatch):
    proxy = _guard()
    post = {"tool": "http_proxy", "method": "POST", "url": ORIGIN + "/write", "max_calls": 5}
    proxy.grant_approval(_approval("RUN-0", post), intent_id="own1")
    arguments = {"method": "POST", "url": ORIGIN + "/write"}

    def probe() -> tuple[bool, bool]:
        owner = proxy.check(HTTP_PROXY, arguments, worker_run_id="w-own1")
        other = proxy.check(HTTP_PROXY, arguments, worker_run_id="w-oth1")
        return owner.allowed, other.allowed

    # Before the withdrawal: the owner is served (positive control), another worker is not.
    assert probe() == (True, False)
    seen: list[tuple[str, tuple[bool, bool]]] = []
    original = proxy._ledger.revoke

    def revoke(ref):
        seen.append(("ledger_live", probe()))
        result = original(ref)
        seen.append(("ledger_gone", probe()))
        return result

    monkeypatch.setattr(proxy._ledger, "revoke", revoke)
    assert proxy.revoke_permission("RUN-0") == (5, 2)
    # Throughout the transition the binding is still in force: another owner is never served.
    assert seen == [("ledger_live", (True, False)), ("ledger_gone", (False, False))]
    assert probe() == (False, False)
    assert proxy.revoke_permission("RUN-0") == (0, 0)


def test_w2r5_finalize_input_fault_makes_synthesis_unavailable_without_a_call():
    class FaultAtFinalize(RecordingOps):
        def issue_round(self, store, journal, **kwargs):
            if kwargs["round_index"] == 2:
                raise LineageFault(SnapshotFault.BINDING)
            return super().issue_round(store, journal, **kwargs)

    def run(ops):
        planner = Planner([_go(_task("f1"))])
        result, events, ops = _run(planner, Worker(), ops=ops, max_rounds=1)
        return planner, result, events, ops

    planner, result, events, ops = run(FaultAtFinalize())
    control_planner, control, control_events, _ = run(RecordingOps())
    text = "intent lineage context unavailable: binding"
    assert planner.finalize_kwargs == []
    synthesis = [e for e in events if e.event == EngineEventType.FINAL_SYNTHESIS.value]
    assert len(synthesis) == 1
    assert (synthesis[0].data["status"], synthesis[0].data["detail"]) == ("unavailable", text)
    assert text in result.error
    assert result.state.final_synthesis == ""
    # Not charged: the control run's synthesis costs one step more.
    assert len(control_planner.finalize_kwargs) == 1
    control_synthesis = [
        e for e in control_events if e.event == EngineEventType.FINAL_SYNTHESIS.value]
    assert control_synthesis[0].data["status"] == "completed"
    assert result.state.steps_used == control.state.steps_used - 1
    # Settlement, checked independently of the synthesis: the unavailable synthesis claims no
    # outcome, and the settled verdict is the one the control settles without lineage faults.
    assert result.settlement is not None
    settled = {key: result.settlement[key]
               for key in ("assessment", "objective_outcome", "stop_reason", "status")}
    assert settled == {"assessment": "incomplete", "objective_outcome": "incomplete",
                       "stop_reason": "max_rounds", "status": "completed"}
    assert settled == {key: control.settlement[key] for key in settled}
    assert result.stop_reason is control.stop_reason is EngineStopReason.MAX_ROUNDS


def test_w2r6_two_consecutive_g2_empty_decisions_end_incomplete():
    host = FakeLineageHost()
    markers = ["gxone", "gxtwo"]

    def gate(requests, mapping):
        host.register(markers.pop(0))
        return True

    planner = Planner([
        _go(_task("ga_gxone"), requests=[_get("/a")], owners={0: ("ga_gxone",)}),
        _go(_task("gb_gxtwo"), requests=[_get("/b")], owners={0: ("gb_gxtwo",)}),
        _go(_task("never")),
    ])
    worker = Worker()
    result, _events, ops = _run(planner, worker, host=host, gate=gate, max_rounds=5)
    assert len(planner.calls) == 2
    assert [d.intents for d in ops.acc.decisions] == [(), ()]
    assert worker.started == []
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED)
    assert result.settlement is not None


def test_w2r6_g1_then_g2_rejected_only_decisions_end_incomplete():
    host = FakeLineageHost()

    def gate(requests, mapping):
        host.register("gxtwo")
        return True

    planner = Planner([
        _go(_task("ra", refs=("nope1",))),
        _go(_task("gb_gxtwo"), requests=[_get("/b")], owners={0: ("gb_gxtwo",)}),
        _go(_task("never")),
    ])
    worker = Worker()
    result, _events, ops = _run(planner, worker, host=host, gate=gate, max_rounds=5)
    assert len(planner.calls) == 2
    assert [d.intents for d in ops.acc.decisions] == [(), ()]
    assert worker.started == []
    assert (result.status, result.stop_reason) == (
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED)


def test_w2r6_rejected_only_then_work_then_rejected_only_does_not_end_the_run():
    host = FakeLineageHost()

    def gate(requests, mapping):
        host.register("gxtwo")
        return True

    planner = Planner([
        _go(_task("ra", refs=("nope1",))),
        _go(_task("ok1")),
        _go(_task("gb_gxtwo"), requests=[_get("/b")], owners={0: ("gb_gxtwo",)}),
        _go(_task("ok2")),
        _done(),
    ])
    worker = Worker()
    result, _events, _ops = _run(planner, worker, host=host, gate=gate, max_rounds=6)
    assert worker.started == ["ok1", "ok2"]
    assert result.stop_reason is EngineStopReason.PLANNER_COMPLETED


def _w2r7_run(*, register: bool):
    host = FakeLineageHost()
    events: list[Any] = []
    cut: list[int] = []

    def gate(requests, mapping):
        cut.append(len(events))
        if register:
            host.register("cx_targ")
        return True

    target = _task("cx_targ1", steps=40)
    planner = Planner([
        _go(_task("ind1"), target, _task("drp1"),
            requests=[_get("/c"), _get("/i")], owners={0: (target.id,), 1: ("ind1",)}),
        _done(),
    ])
    worker = Worker()
    engine = ExplorationEngine(planner, worker, lineage_host=host, lineage_ops=RecordingOps(),
                               permission_gate=gate)
    result = engine.run(
        ObjectiveSpec("Goal", constraints=_constraints(max_total_steps=20,
                                                       max_intents_per_round=2)),
        run_id=RUN, on_event=events.append,
    )
    return result, events, cut, worker


def test_w2r7_recorded_post_g2_decision_projects_the_suppressed_owner():
    result, events, cut, worker = _w2r7_run(register=True)
    assert worker.started == ["ind1"]
    assert ("lineage:r1:i1", "input_unavailable") in _skips(events)
    state = json.loads(json.dumps(to_jsonable(result.state)))
    # The suppressed owner becomes its receipt placeholder; the unaffected owner is kept.
    assert state["decisions"][0]["permission_intents"] == {
        "0": ["lineage:r1:i1"], "1": ["ind1"]}
    assert "cx_targ" not in json.dumps(state["decisions"])
    assert "cx_targ" not in json.dumps(state)
    # Alongside the event stream: nothing after the registration carries the ID.
    assert cut and "cx_targ" not in _host_text(events[cut[0]:])


def test_w2r7_control_without_registration_records_the_submitted_owners():
    result, _events, _cut, worker = _w2r7_run(register=False)
    assert worker.started == ["ind1", "cx_targ1"]
    state = json.loads(json.dumps(to_jsonable(result.state)))
    assert state["decisions"][0]["permission_intents"] == {"0": ["cx_targ1"], "1": ["ind1"]}


def test_w2r8_overlapping_withdrawals_of_one_ref_report_the_spend_once(monkeypatch):
    proxy = _guard()
    post = {"tool": "http_proxy", "method": "POST", "url": ORIGIN + "/write", "max_calls": 7}
    proxy.grant_approval(_approval("RUN-0", post), intent_id="own1")
    arguments = {"method": "POST", "url": ORIGIN + "/write"}
    assert proxy.check(HTTP_PROXY, arguments, worker_run_id="w-own1").allowed
    park = Park()
    original = proxy._ledger.revoke
    calls: list[str] = []

    def revoke(ref):
        result = original(ref)
        calls.append(ref)
        if len(calls) == 1:
            # The first withdrawal pauses right after the real ledger removal.
            park.wait()
        return result

    monkeypatch.setattr(proxy._ledger, "revoke", revoke)
    box: dict[str, tuple[int, int]] = {}
    first = threading.Thread(target=lambda: box.setdefault("first",
                                                           proxy.revoke_permission("RUN-0")))
    second = threading.Thread(target=lambda: box.setdefault("second",
                                                            proxy.revoke_permission("RUN-0")))
    first.start()
    assert park.parked.wait(5)
    second.start()
    # Unserialized, the second withdrawal completes here and takes the guard entry.
    second.join(0.5)
    park.release.set()
    first.join(5)
    second.join(5)
    assert not first.is_alive() and not second.is_alive()
    assert box == {"first": (7, 1), "second": (0, 0)}
    assert sum(used for _max, used in box.values()) == 1
    assert proxy.revoke_permission("RUN-0") == (0, 0)
    assert not proxy.check(HTTP_PROXY, arguments, worker_run_id="w-own1").allowed
