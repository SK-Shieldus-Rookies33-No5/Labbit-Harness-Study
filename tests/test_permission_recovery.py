"""Permission recovery keeps the original round and a single public settlement."""

import hashlib
import io
import json
import shutil
import sqlite3
import sys
from dataclasses import replace
from threading import Event, Lock

import pytest

from base_harness import worker_profiles
from base_harness.app import Harness, _write_engine_reports
from base_harness.config import Approval, HarnessConfig, PolicyConfig, ToolLimits, load_approvals
from base_harness.documents import read_document
from base_harness.engine import ExplorationEngine, RunManager
from base_harness.engine.runtime import PermissionWindow
from base_harness.errors import ConfigError, PermissionRequestDenied, PlanningError
from base_harness.planner import Planner as ModelPlanner
from base_harness.policy import DefaultPolicyGuard
from base_harness.review_approvals import main as review_main
from base_harness.review_approvals import prepare_revision
from base_harness.run_db import NAME, RunDB
from base_harness.run_plan import _review_permissions
from base_harness.settlement import Criteria, Rule
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.types import (
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunConstraints,
    RunResult,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolSpec,
    ToolStatus,
    WorkerExecutionArtifact,
)
from base_harness.worker_profiles import CapabilitySnapshot, load_snapshot


class Planner:
    snapshot = load_snapshot()

    def __init__(self, revision=None):
        self.revision = revision
        self.revision_calls = 0

    def decide(self, *_args, **_kwargs):
        a = IntentTask("A", "do A", "A task", "A instructions", (), 2, 1)
        b = IntentTask(
            "B",
            "compare B",
            "B task",
            "B instructions",
            (),
            2,
            0,
            profile_id="document_comparison",
            inputs=("before", "after"),
        )
        c = IntentTask("C", "summarize A", "C task", "C instructions", (), 2, 0, depends_on=("A",))
        return PlannerDecision(
            1,
            PlannerAction.CONTINUE,
            "go",
            (a, b, c),
            permission_requests=(
                {
                    "tool": "http_request",
                    "method": "GET",
                    "url": "https://allowed.test/a?token=PRIVATE_MARKER",
                    "max_calls": 2,
                },
            ),
            permission_intents={0: ("A",)},
        )

    def revise_permission(self, request, **_kwargs):
        self.revision_calls += 1
        return (
            self.revision
            if self.revision is not None
            else {
                **request,
                "url": "https://allowed.test/a",
                "max_calls": 1,
            }
        )


class Worker:
    def __init__(self):
        self.calls = []
        self.instructions = {}
        self.prerequisites = {}
        self.b_done = Event()

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        self.calls.append(intent.id)
        self.instructions[intent.id] = intent.instructions
        if "prerequisite_outputs" in kwargs:
            self.prerequisites[intent.id] = kwargs["prerequisite_outputs"]
        if intent.id == "B":
            self.b_done.set()
        text = f"text\n{intent.id}\n"
        result = RunResult(
            f"w-{intent.id}", intent.task, StopReason.COMPLETED, text, (), 1, 0, "", ""
        )
        summary = IntentExecutionSummary(
            intent.id,
            f"w-{intent.id}",
            round_index,
            intent.intent,
            "",
            StopReason.COMPLETED,
            text,
            1,
            0,
            progressed=True,
        )
        return WorkerExecutionArtifact(intent.id, f"w-{intent.id}", result, "", "", summary=summary)


def setup(
    tmp_path, *, after=True, revision=None, gate=None, after_commit=None,
    max_revisions=1, grant=lambda: None,
):
    planner, worker = Planner(revision), Worker()

    def original(_requests):
        raise PermissionRequestDenied("invalid_url", 0)

    def revised(requests, commit, details):
        assert details["original"]["url"] == "https://allowed.test/a?token=PRIVATE_MARKER"
        assert details["candidate"]["url"] == "https://allowed.test/a"
        assert details["comparison"] == "changed_or_unverified"
        if gate is not None:
            gate(worker)
        approved = commit(grant)
        if after_commit is not None:
            after_commit()
        return approved

    manager = RunManager(
        lambda spec, directory: ExplorationEngine(
            planner,
            worker,
            permission_gate=original,
            permission_recovery_gate=revised,
            document_reader=lambda identifier, digest: read_document(directory, identifier, digest),
        ),
        out_dir=tmp_path,
        on_run_complete=lambda result, directory: (
            _write_engine_reports(result, directory, events_path=str(directory / NAME)),
            str(directory / NAME),
        ),
    )
    spec = ObjectiveSpec(
        "synthetic",
        required_work={"work_A": ("A",)},
        criteria=Criteria(
            tuple(
                Rule(
                    f"{identifier}_output",
                    "csv",
                    columns=("text",),
                    attempts=(identifier,),
                    producer="worker_output",
                )
                for identifier in ("A", "B", "C")
            )
        ),
        constraints=RunConstraints(
            max_rounds=1,
            max_total_steps=12,
            max_total_tool_calls=3,
            max_intents_per_round=3,
            max_permission_revisions=max_revisions,
        ),
    )
    docs = {"before": b"old", **({"after": b"new"} if after else {})}
    return manager, spec, docs, planner, worker


def public_evidence(tmp_path, run_id):
    db_path = tmp_path / run_id / NAME
    original = RunDB(db_path)
    published_json = original.report(run_id, "json")
    published_markdown = original.report(run_id, "markdown")
    copied = tmp_path / f"{run_id}-reopened.sqlite3"
    shutil.copyfile(db_path, copied)
    with sqlite3.connect(copied) as db:
        receipts = db.execute(
            "SELECT attempt,origin,claimed,data FROM receipts ORDER BY seq"
        ).fetchall()
    archive = RunDB(copied)
    assert archive.report(run_id, "json") == published_json
    assert archive.report(run_id, "markdown") == published_markdown
    events = archive.events(run_id)
    decision = archive.outcome(run_id)
    assert len([item for item in events if item["event"] == "engine_run_finished"]) == 1
    assert b"PRIVATE_MARKER" not in db_path.read_bytes()
    return receipts, events, decision


def assert_review_outcome(events, phase, code, revision_status, result):
    (terminal,) = [e["data"] for e in events if e["event"] == "engine_run_finished"]
    assert terminal["status"] == result.status.value
    assert terminal["stop_reason"] == result.stop_reason.value
    assert terminal["incomplete_work"] == len(result.incomplete_work)
    review = terminal["permission_review"]
    assert (review["phase"], review["reason_code"], review["revision_status"]) == (
        phase, code, revision_status,
    )


def test_revised_approval_resumes_original_A_and_C_after_B(tmp_path):
    reviewing, release = Event(), Event()

    def gate(worker):
        reviewing.set()
        assert release.wait(2)
        assert worker.calls == ["B"]

    manager, spec, docs, planner, worker = setup(tmp_path, gate=gate)
    try:
        snapshot = manager.start_run(spec, run_id="run", documents=docs, background=True)
        assert snapshot.run_id == "run"
        assert reviewing.wait(2) and worker.b_done.wait(2)
        assert worker.calls == ["B"]
        release.set()
        result = manager.wait("run", timeout_s=3)
        assert result.stop_reason.value == "permission_recovery_completed"
        assert worker.calls == ["B", "A", "C"]
        assert worker.instructions["C"] == "C instructions"
        assert "Verified prerequisite outputs" not in worker.instructions["C"]
        assert worker.prerequisites["C"] == (("A", "text\nA\n"),)
        assert "A" not in worker.prerequisites and "B" not in worker.prerequisites
        assert planner.revision_calls == 1
        receipts, events, decision = public_evidence(tmp_path, "run")
        assert [(row[0], row[1], row[2]) for row in receipts] == [
            (identifier, "run", hashlib.sha256(f"text\n{identifier}\n".encode()).hexdigest())
            for identifier in ("A", "B", "C")
        ]
        assert decision.get("unfinished", []) == []
        assert decision["objective_outcome"] == "achieved"
        permissions = [item["data"] for item in events if item["event"] == "permission_decision"]
        assert [item["approved"] for item in permissions] == [False, True]
        assert_review_outcome(
            events, "revision", "approved", "approved", manager.get_result("run")
        )
        assert b"PRIVATE_MARKER" in (tmp_path / "run" / ".permission-review.jsonl").read_bytes()
        with pytest.raises(ConfigError):
            load_approvals(tmp_path / "run" / ".permission-review.jsonl")
    finally:
        release.set()
        manager.shutdown()


@pytest.mark.parametrize(
    "after,revision,max_revisions,expected_B",
    [
        (
            True,
            {"tool": "http_request", "method": "GET", "url": "https://evil.test/a", "max_calls": 3},
            1,
            ["B"],
        ),
        (
            False,
            {"tool": "http_request", "method": "GET", "url": "https://evil.test/a", "max_calls": 3},
            1,
            [],
        ),
        (True, None, 0, ["B"]),
    ],
)
def test_denial_or_missing_pinned_input_never_starts_A_or_C(
    tmp_path,
    after,
    revision,
    max_revisions,
    expected_B,
):
    manager, spec, docs, planner, worker = setup(
        tmp_path, after=after, revision=revision, max_revisions=max_revisions
    )
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.stop_reason.value == "permission_denied"
        assert worker.calls == expected_B
        receipts, events, decision = public_evidence(tmp_path, "run")
        assert decision["unfinished"] == ["work_A"]
        assert [row[0] for row in receipts] == expected_B
    finally:
        manager.shutdown()


def test_pinned_comparison_uses_registered_bytes_at_actual_text_tool(tmp_path, monkeypatch):
    base = load_snapshot()
    observed = []
    tool = base.tools["text_compare_documents"]
    primitive = replace(
        tool.primitive,
        run=lambda inputs, _options: (
            observed.append(
                tuple(
                    hashlib.sha256(inputs[key].encode()).hexdigest() for key in ("before", "after")
                )
            )
            or "compared"
        ),
    )
    pinned = replace(tool, primitive=primitive)
    snapshot = CapabilitySnapshot(base.profiles, {**base.tools, tool.id: pinned}, base.digest)
    monkeypatch.setattr(worker_profiles, "load_snapshot", lambda: snapshot)

    class Model:
        def __init__(self):
            self.calls = 0

        def complete(self, _messages, _tools):
            self.calls += 1
            if self.calls == 1:
                return ModelResponse(
                    Message(
                        "assistant",
                        tool_calls=(
                            ToolCall(
                                "diff",
                                "text_compare_documents",
                                {"before": "WRONG", "after": "WRONG"},
                            ),
                        ),
                    ),
                    FinishReason.TOOL_CALLS,
                )
            return ModelResponse(
                Message("assistant", "alpha beta PRIVATE_DOCUMENT_TEXT"), FinishReason.STOP
            )

    class DocumentPlanner:
        def decide(self, *_args, **_kwargs):
            b = IntentTask(
                "B",
                "compare",
                "compare",
                "compare",
                (),
                2,
                1,
                profile_id="document_comparison",
                inputs=("before", "after"),
            )
            return PlannerDecision(1, PlannerAction.CONTINUE, "go", (b,))

    DocumentPlanner.snapshot = snapshot

    # Use the real worker wiring while keeping the planner decision deterministic.
    model = Model()
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path), model=model, tools=[]
    )
    manager = harness.create_manager(out_dir=tmp_path)
    manager._factory = lambda spec, directory: replace_planner(
        harness._build_engine(spec, directory, planner_model=None, revalidator=None, exporter=None),
        DocumentPlanner(),
    )
    try:
        manager.start_run(
            ObjectiveSpec("compare", constraints=RunConstraints(max_rounds=1)),
            run_id="doc",
            documents={"before": b"alpha", "after": b"beta"},
        )
        assert not manager.get_result("doc").incomplete_work
        assert "B" in manager.get_result("doc").worker_artifacts, (
            manager.get_result("doc").status,
            manager.get_result("doc").error,
        )
        assert observed == [
            (hashlib.sha256(b"alpha").hexdigest(), hashlib.sha256(b"beta").hexdigest())
        ]
        assert b"WRONG" not in (tmp_path / "doc" / NAME).read_bytes()
        assert b"PRIVATE_DOCUMENT_TEXT" not in (tmp_path / "doc" / NAME).read_bytes()
        assert (
            "PRIVATE_DOCUMENT_TEXT"
            not in manager.get_result("doc").state.summaries[0].final_text
        )
        assert (tmp_path / "doc" / "workers" / "B").stat().st_mode & 0o777 == 0o700
    finally:
        manager.shutdown()


def replace_planner(engine, planner):
    engine._planner = planner
    return engine


def test_permission_mapping_without_requests_is_planner_error():
    decision = {
        "action": "continue", "summary": "x",
        "intents": [{"id": "x", "intent": "x", "task": "x", "instructions": "x",
                     "profile_id": "general", "max_steps": 1, "max_tool_calls": 0}],
        "permission_intents": {"0": ["x"]},
    }
    with pytest.raises(PlanningError, match="permission request"):
        ModelPlanner(object(), ToolRegistry()).parse_decision(
            ObjectiveSpec("x"), json.dumps(decision)
        )


def test_revision_model_sees_only_masked_request_structure():
    class Model:
        def __init__(self):
            self.messages = None

        def complete(self, messages, tools):
            self.messages = messages
            assert tools == []
            return ModelResponse(
                Message(
                    "assistant",
                    json.dumps(
                        {
                            "request_index": 0,
                            "operation": "remove_query",
                            "max_calls": 1,
                        }
                    ),
                ),
                FinishReason.STOP,
            )

    model = Model()
    planner = ModelPlanner(model, ToolRegistry())
    original = {
        "tool": "http_request",
        "method": "GET",
        "url": "https://private.test/secret-path?token=PRIVATE_MARKER",
        "max_calls": 2,
    }
    candidate = planner.revise_permission(
        original, request_index=0, reason_code="invalid_url", purpose="document_comparison"
    )
    assert candidate == {**original, "url": "https://private.test/secret-path", "max_calls": 1}
    wire = json.dumps([message.content for message in model.messages])
    assert all(marker not in wire for marker in ("PRIVATE_MARKER", "private.test", "secret-path"))


def test_cancel_after_review_callback_prevents_new_work_and_one_terminal_event(tmp_path):
    holder = {}
    manager, spec, docs, planner, worker = setup(
        tmp_path, after_commit=lambda: holder["manager"].cancel_run("run")
    )
    holder["manager"] = manager
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.status.value == "cancelled"
        assert result.exit_code == 130
        assert not ({"A", "C"} & set(worker.calls))
        assert worker.calls.count("B") <= 1
        receipts, events, decision = public_evidence(tmp_path, "run")
        assert decision["status"] == "cancelled"
        assert planner.revision_calls == 1
    finally:
        manager.shutdown()


@pytest.mark.parametrize("deny", [True, False])
def test_cancel_inside_original_gate_starts_no_revision_or_worker(tmp_path, deny):
    manager, spec, docs, planner, worker = setup(tmp_path)
    old_factory = manager._factory

    def factory(spec, directory):
        engine = old_factory(spec, directory)

        def cancel_and_deny(_requests):
            manager.cancel_run("run")
            if deny:
                raise PermissionRequestDenied("invalid_url", 0)
            return True

        engine._permission_gate = cancel_and_deny
        return engine

    manager._factory = factory
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.status.value == "cancelled"
        assert result.exit_code == 130
        assert worker.calls == []
        assert planner.revision_calls == 0
        _receipts, events, decision = public_evidence(tmp_path, "run")
        assert decision["status"] == "cancelled"
        permission = next(
            event["data"] for event in events if event["event"] == "permission_decision"
        )
        assert permission["approved"] is not deny
        assert len([event for event in events if event["event"] == "engine_run_finished"]) == 1
    finally:
        manager.shutdown()


@pytest.mark.parametrize("revision_limit", [0, 1])
def test_revision_does_not_borrow_independent_work_budget(tmp_path, revision_limit):
    manager, spec, docs, planner, worker = setup(tmp_path, max_revisions=revision_limit)
    spec = replace(spec, constraints=replace(spec.constraints, max_total_steps=3))
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        assert worker.calls == ["B"]
        result = manager.get_result("run")
        expected_reason = "budget" if revision_limit else "permission_denied"
        assert any(
            w.intent_id == "A" and w.reason == expected_reason for w in result.incomplete_work
        )
        receipts, _events, decision = public_evidence(tmp_path, "run")
        assert [row[0] for row in receipts] == ["B"]
        assert decision["unfinished"] == ["work_A"]
    finally:
        manager.shutdown()


def test_private_revision_display_shows_approval_url(monkeypatch, capsys):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    request = Approval("ref", "http_request", "GET", "https://private.test/SECRET", 1)
    monkeypatch.setattr(sys, "stdin", Terminal("y\n"))
    assert (
        _review_permissions(
            (request,), {"comparison": "changed_or_unverified", "original_hash": "abc"}
        )
        is True
    )
    shown = capsys.readouterr().err
    assert "https://private.test/SECRET" in shown
    assert "changed_or_unverified" in shown and "abc" in shown
    monkeypatch.setattr(sys, "stdin", Terminal("r\n"))
    assert _review_permissions((request,)) == "request_revision"


def test_late_model_revision_is_discarded_after_cancel_and_publication(tmp_path, monkeypatch):
    entered, release = Event(), Event()
    discarded = Event()
    original_record = PermissionWindow.record

    def observe_record(window, item):
        original_record(window, item)
        if item["status"] == "discarded":
            discarded.set()

    monkeypatch.setattr(PermissionWindow, "record", observe_record)
    manager, spec, docs, planner, worker = setup(tmp_path)

    def slow_revision(request, **_kwargs):
        planner.revision_calls += 1
        entered.set()
        assert release.wait(3)
        return {**request, "url": "https://allowed.test/a", "max_calls": 1}

    planner.revise_permission = slow_revision
    try:
        manager.start_run(spec, run_id="run", documents=docs, background=True)
        assert entered.wait(2)
        manager.cancel_run("run")
        manager.wait("run", timeout_s=3)
        db_path = tmp_path / "run" / NAME
        before = db_path.read_bytes()
        release.set()
        assert discarded.wait(2)
        review_path = tmp_path / "run" / ".permission-review.jsonl"
        assert b"discarded" in review_path.read_bytes()
        assert db_path.read_bytes() == before
        assert not ({"A", "C"} & set(worker.calls))
        assert planner.revision_calls == 1
        _receipts, events, decision = public_evidence(tmp_path, "run")
        assert decision["status"] == "cancelled"
        assert len([item for item in events if item["event"] == "engine_run_finished"]) == 1
    finally:
        release.set()
        manager.shutdown()


def test_late_operator_approval_cannot_commit_after_deadline(tmp_path):
    reviewing, release = Event(), Event()
    clock_lock = Lock()
    now = [1000.0]

    def clock():
        with clock_lock:
            return now[0]

    def gate(_worker):
        reviewing.set()
        assert release.wait(3)

    manager, spec, docs, planner, worker = setup(tmp_path, gate=gate)
    spec = replace(
        spec, constraints=replace(spec.constraints, max_run_seconds=10, finalize_reserve_s=1)
    )
    old_factory = manager._factory

    def factory(spec, directory):
        engine = old_factory(spec, directory)
        engine._monotonic = clock
        return engine

    manager._factory = factory
    try:
        manager.start_run(spec, run_id="run", documents=docs, background=True)
        assert reviewing.wait(2) and worker.b_done.wait(2)
        with clock_lock:
            now[0] += 20
        manager.wait("run", timeout_s=3)
        assert not ({"A", "C"} & set(worker.calls))
        db_path = tmp_path / "run" / NAME
        before = db_path.read_bytes()
        release.set()
        assert manager.get_result("run").stop_reason.value == "deadline_exceeded"
        assert db_path.read_bytes() == before
        _receipts, events, decision = public_evidence(tmp_path, "run")
        assert_review_outcome(
            events, "revision", "deadline_exceeded", "discarded", manager.get_result("run")
        )
        assert decision["unfinished"] == ["work_A"]
    finally:
        release.set()
        manager.shutdown()


@pytest.fixture
def revision_grant():
    approval = Approval("revision-test", "http_send", "POST", "https://allowed.test/a", max_calls=1)
    runs = []
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("allowed.test",)))
    registry = ToolRegistry()

    def handler(_args, _context):
        runs.append("started")
        return "synthetic"

    registry.register(
        ToolSpec(
            approval.tool, "Synthetic handler",
            {"type": "object", "properties": {"url": {"type": "string"}}}, handler,
            mutating=True, url_params=("url",),
        )
    )
    executor = DefaultToolExecutor(registry, guard, ToolLimits())

    def try_call(expected):
        call = ToolCall("call", approval.tool, {"url": approval.url, "method": approval.method})
        result = executor.execute(call, ToolContext("run", call.id))
        assert result.status is (ToolStatus.OK if expected else ToolStatus.BLOCKED)
        assert len(runs) == int(expected)
        assert result.approval_ref == (approval.approval_ref if expected else "")

    return lambda: guard.grant_approval(approval), try_call


@pytest.mark.parametrize("record_failure", ["approved", "persistent", None])
def test_revision_requires_final_record_before_grant(
    tmp_path, monkeypatch, record_failure, revision_grant,
):
    original_record = PermissionWindow.record
    grant, try_call = revision_grant

    def record(window, item):
        if item.get("status") == "approved":
            try_call(False)
        if item.get("status") == "approved" and record_failure:
            raise OSError("synthetic final record failure")
        if item.get("status") == "revision_failed" and record_failure == "persistent":
            raise OSError("synthetic fallback record failure")
        original_record(window, item)

    monkeypatch.setattr(PermissionWindow, "record", record)
    manager, spec, docs, _planner, worker = setup(tmp_path, grant=grant)
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        events = RunDB(tmp_path / "run" / NAME).events("run")
        approved = [
            item for item in events
            if item["event"] == "permission_decision" and item["data"].get("approved")
        ]
        try_call(record_failure is None)
        assert len(approved) == int(record_failure is None)
        assert ("A" in worker.calls) is (record_failure is None)
        assert "B" in worker.calls
    finally:
        manager.shutdown()


def test_late_revision_record_cannot_grant_or_resume(tmp_path, monkeypatch, revision_grant):
    entered, release = Event(), Event()
    discarded = Event()
    grant, try_call = revision_grant
    clock_lock = Lock()
    now = [1000.0]

    def clock():
        with clock_lock:
            return now[0]
    original_record = PermissionWindow.record

    def pause_approved(window, item):
        if item.get("status") == "approved":
            entered.set()
            assert release.wait(3)
        original_record(window, item)
        if item.get("status") == "discarded":
            discarded.set()

    monkeypatch.setattr(PermissionWindow, "record", pause_approved)
    manager, spec, docs, _planner, worker = setup(tmp_path, grant=grant)
    spec = replace(spec, constraints=replace(
        spec.constraints, max_run_seconds=10, finalize_reserve_s=1
    ))
    old_factory = manager._factory

    def factory(spec, directory):
        engine = old_factory(spec, directory)
        engine._monotonic = clock
        return engine

    manager._factory = factory
    try:
        manager.start_run(spec, run_id="run", documents=docs, background=True)
        assert entered.wait(2)
        with clock_lock:
            now[0] += 20
        result = manager.wait("run", timeout_s=3)
        assert result.stop_reason.value != "permission_recovery_completed"
        assert not ({"A", "C"} & set(worker.calls))
        events = RunDB(tmp_path / "run" / NAME).events("run")
        assert not any(
            item["event"] == "permission_decision" and item["data"].get("approved")
            for item in events
        )
        release.set()
        assert discarded.wait(2)
        try_call(False)
    finally:
        release.set()
        manager.shutdown()


def test_manager_exception_closes_revision_window_before_fallback_settlement(tmp_path):
    class BrokenEngine:
        def run(self, _spec, *, permission_window, **_kwargs):
            assert permission_window.open()
            raise RuntimeError("synthetic engine failure")

    manager = RunManager(lambda _spec, _directory: BrokenEngine(), out_dir=tmp_path)
    try:
        manager.start_run(ObjectiveSpec("broken"), run_id="run")
        entry = manager._require("run")
        assert not entry.permission_window.is_open()
        result = manager.get_result("run")
        assert result.status.value == "failed"
        assert result.exit_code == 1
        events = RunDB(tmp_path / "run" / NAME).events("run")
        assert len([item for item in events if item["event"] == "engine_run_finished"]) == 1
    finally:
        manager.shutdown()


def test_failed_run_reservation_cleans_pinned_documents(tmp_path, monkeypatch):
    manager, spec, docs, _planner, _worker = setup(tmp_path)
    run_dir = tmp_path / "run"
    from base_harness.settlement import SettlementStore

    def failed_start(*_args, **_kwargs):
        raise RuntimeError("reservation failed")

    monkeypatch.setattr(SettlementStore, "start", failed_start)
    try:
        with pytest.raises(RuntimeError, match="reservation failed"):
            manager.start_run(spec, run_id="run", documents=docs)
        assert not (run_dir / ".documents").exists()
    finally:
        manager.shutdown()


def test_changed_pinned_document_is_input_unavailable(tmp_path):
    manager, spec, docs, planner, worker = setup(tmp_path, max_revisions=0)
    original_decide = planner.decide

    def tamper(*args, **kwargs):
        (tmp_path / "run" / ".documents" / "after").write_bytes(b"changed-after-pin")
        return original_decide(*args, **kwargs)

    planner.decide = tamper
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert worker.calls == []
        assert any(
            item.intent_id == "B" and item.reason == "input_unavailable"
            for item in result.incomplete_work
        )
        receipts, events, decision = public_evidence(tmp_path, "run")
        assert receipts == []
        assert decision["unfinished"] == ["work_A"]
    finally:
        manager.shutdown()


def test_unknown_denial_code_and_boolean_index_are_not_public(tmp_path):
    manager, spec, docs, planner, worker = setup(tmp_path, max_revisions=0)

    def corrupt(_requests):
        raise PermissionRequestDenied("PRIVATE_MARKER", True)

    old_factory = manager._factory

    def factory(spec, directory):
        engine = old_factory(spec, directory)
        engine._permission_gate = corrupt
        return engine

    manager._factory = factory
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.status.value == "failed"
        _receipts, events, decision = public_evidence(tmp_path, "run")
        original = next(item["data"] for item in events if item["event"] == "permission_decision")
        assert original["reason_code"] == "gate_error"
        assert "request_index" not in original
        assert b"PRIVATE_MARKER" not in (tmp_path / "run" / NAME).read_bytes()
        assert worker.calls == []
    finally:
        manager.shutdown()


@pytest.mark.parametrize("code", ["gate_error", "reviewer_unavailable", "gate_unavailable"])
def test_original_gate_failure_starts_no_worker(tmp_path, code):
    manager, spec, docs, planner, worker = setup(tmp_path)
    old_factory = manager._factory

    def factory(spec, directory):
        engine = old_factory(spec, directory)
        engine._permission_gate = lambda _requests: (_ for _ in ()).throw(
            PermissionRequestDenied(code, 0)
        )
        return engine

    manager._factory = factory
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.status.value == "failed"
        assert result.stop_reason.value == "permission_denied"
        assert worker.calls == []
        assert planner.revision_calls == 0
        receipts, events, _decision = public_evidence(tmp_path, "run")
        assert not receipts
        assert_review_outcome(events, "initial", code, "not_started", result)
    finally:
        manager.shutdown()


def test_unmapped_tool_free_intent_resumes_after_approval(tmp_path):
    manager, spec, docs, planner, worker = setup(tmp_path)
    decide = planner.decide

    def with_extra(*args, **kwargs):
        decision = decide(*args, **kwargs)
        extra = IntentTask("D", "do D", "D task", "D instructions", (), 1, 0)
        return replace(decision, intents=(*decision.intents, extra))

    planner.decide = with_extra
    spec = replace(spec, constraints=replace(spec.constraints, max_intents_per_round=4))
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert worker.calls == ["B", "A", "C", "D"] or worker.calls == ["B", "A", "D", "C"]
        assert result.stop_reason.value == "permission_recovery_completed"
        assert "D" not in result.skipped_intent_ids
    finally:
        manager.shutdown()


def test_denial_blocks_mapped_and_dependent_intents_without_planner_selected_tools(tmp_path):
    # Intents carry no planner-selected tools; the mapping alone decides what is blocked.
    manager, spec, docs, planner, worker = setup(tmp_path)
    decide = planner.decide

    def with_unmapped_tool_user(*args, **kwargs):
        decision = decide(*args, **kwargs)
        assert all(item.tools == () for item in decision.intents)
        extra = IntentTask("E", "do E", "E task", "E instructions", (), 2, 1)
        return replace(decision, intents=(*decision.intents, extra))

    planner.decide = with_unmapped_tool_user
    spec = replace(spec, constraints=replace(spec.constraints, max_intents_per_round=4))
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        # A (mapped) and C (depends on A) wait for the revised approval and then run in
        # order; the unmapped tool-using E is not blocked and still runs.
        assert worker.calls[0] == "B"
        assert worker.calls.index("A") < worker.calls.index("C")
        assert sorted(worker.calls) == ["A", "B", "C", "E"]
        assert planner.revision_calls == 1
        assert result.stop_reason.value == "permission_recovery_completed"
        _receipts, events, _decision = public_evidence(tmp_path, "run")
        permissions = [item["data"] for item in events if item["event"] == "permission_decision"]
        assert [item["approved"] for item in permissions] == [False, True]
    finally:
        manager.shutdown()


@pytest.mark.parametrize("after_denial", [False, True])
def test_document_dependent_cannot_consume_public_completion_marker(tmp_path, after_denial):
    manager, spec, docs, planner, worker = setup(tmp_path)
    original_decide = planner.decide

    def with_document_dependent(*args, **kwargs):
        decision = original_decide(*args, **kwargs)
        dependent = IntentTask(
            "E", "use private B result", "E task", "E instructions", (), 1, 0,
            depends_on=("B",),
        )
        decision = replace(decision, intents=(*decision.intents, dependent))
        if not after_denial:
            decision = replace(decision, permission_requests=(), permission_intents={})
        return decision

    planner.decide = with_document_dependent
    spec = replace(spec, constraints=replace(spec.constraints, max_intents_per_round=4))
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert set(worker.calls) == {"A", "B", "C"}
        assert "E" not in worker.instructions
        assert "E" in result.skipped_intent_ids
        assert any(
            item.intent_id == "E" and item.reason == "input_unavailable"
            for item in result.incomplete_work
        )
    finally:
        manager.shutdown()


def test_revised_path_switch_is_rejected_before_approval(tmp_path):
    manager, spec, docs, planner, worker = setup(
        tmp_path,
        revision={
            "tool": "http_request", "method": "GET",
            "url": "https://allowed.test/other", "max_calls": 1,
        },
    )
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.stop_reason.value == "permission_denied"
        assert worker.calls == ["B"]
        assert b"invalid_revision" in (
            tmp_path / "run" / ".permission-review.jsonl"
        ).read_bytes()
    finally:
        manager.shutdown()


def test_reviewer_decline_is_final_and_does_not_revise(tmp_path):
    manager, spec, docs, planner, worker = setup(tmp_path)
    old_factory = manager._factory

    def decline(_requests):
        raise PermissionRequestDenied("reviewer_declined", 0)

    def factory(spec, directory):
        engine = old_factory(spec, directory)
        engine._permission_gate = decline
        return engine

    manager._factory = factory
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        assert planner.revision_calls == 0
        assert worker.calls == ["B"]
        receipts, events, decision = public_evidence(tmp_path, "run")
        assert [row[0] for row in receipts] == ["B"]
        result = manager.get_result("run")
        assert result.status.value == "completed"
        assert result.stop_reason.value == "permission_denied"
        assert_review_outcome(events, "initial", "reviewer_declined", "not_started", result)
        assert {
            w.intent_id: (w.reason, w.detail) for w in result.incomplete_work
            if w.intent_id in {"A", "B", "C"}
        } == {
            "A": ("permission_denied", ""),
            "C": ("input_unavailable", "dependency not ready: no_artifact"),
        }
        assert decision["unfinished"] == ["work_A"]
        assert len([event for event in events if event["event"] == "permission_decision"]) == 1
    finally:
        manager.shutdown()


@pytest.mark.parametrize("next_plan", ["document", "repeat", "reuse_denied_id", "unmapped"])
def test_denial_allows_independent_document_followup_only(tmp_path, next_plan):
    manager, spec, docs, planner, worker = setup(tmp_path, max_revisions=0)
    output = Rule("D_output", "csv", columns=("text",), attempts=("D",), producer="worker_output")
    spec = replace(
        spec, constraints=replace(spec.constraints, max_rounds=3),
        criteria=Criteria((*spec.criteria.rules, output)),
    )
    original = planner.decide()
    followup = replace(original.intents[1], id="A" if next_plan == "reuse_denied_id" else "D")
    if next_plan == "unmapped":
        followup = replace(original.intents[0], id="D")
    rounds = []

    def decide(_spec, state, **_kwargs):
        rounds.append(state.round_index)
        if len(rounds) == 1:
            return original
        if len(rounds) == 2:
            if next_plan == "repeat":
                return replace(original, round_index=2)
            return PlannerDecision(2, PlannerAction.CONTINUE, "compare documents", (followup,))
        return PlannerDecision(3, PlannerAction.COMPLETE, "done", proposed_outcome="achieved")

    planner.decide = decide
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        accepted = next_plan == "document"
        assert rounds == ([0, 1, 2] if accepted else [0, 1])
        assert worker.calls == (["B", "D"] if accepted else ["B"])
        assert result.stop_reason.value == (
            "planner_completed" if accepted else "permission_denied"
        )
        assert result.objective_outcome.value == "incomplete"
        receipts, events, decision = public_evidence(tmp_path, "run")
        assert [row[0] for row in receipts] == worker.calls
        assert decision["unfinished"] == ["work_A"]
        assert [e["data"]["approved"] for e in events if e["event"] == "permission_decision"] == [
            False,
        ]
        assert_review_outcome(events, "initial", "invalid_url", "not_started", result)
    finally:
        manager.shutdown()


def test_optional_denied_task_does_not_erase_verified_independent_goal(tmp_path):
    manager, spec, docs, planner, worker = setup(tmp_path, max_revisions=0)
    spec = replace(
        spec,
        required_work={},
        criteria=Criteria(
            (Rule("B_output", "csv", columns=("text",), attempts=("B",), producer="worker_output"),)
        ),
    )
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.stop_reason.value == "permission_denied"
        assert result.objective_outcome.value == "achieved"
        assert result.exit_code == 0
        assert worker.calls == ["B"]
        _receipts, _events, decision = public_evidence(tmp_path, "run")
        assert decision["objective_outcome"] == "achieved"
    finally:
        manager.shutdown()


def test_revised_gate_failure_is_failed_not_policy_denial(tmp_path):
    def broken_gate(_worker):
        raise RuntimeError("PRIVATE_MARKER internal failure")

    manager, spec, docs, planner, worker = setup(tmp_path, gate=broken_gate)
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.status.value == "failed"
        assert result.stop_reason.value == "permission_denied"
        assert result.exit_code == 1
        assert worker.calls == ["B"]
        _receipts, events, decision = public_evidence(tmp_path, "run")
        assert [
            event["data"].get("reason_code")
            for event in events
            if event["event"] == "permission_decision"
        ] == ["invalid_url", "gate_error"]
        assert_review_outcome(events, "revision", "gate_error", "failed", result)
        assert decision["status"] == "failed"
    finally:
        manager.shutdown()


def test_independent_worker_failure_precedes_denial_when_stop_configured(tmp_path):
    manager, spec, docs, planner, worker = setup(tmp_path, max_revisions=0)
    spec = replace(spec, constraints=replace(spec.constraints, stop_on_worker_failure=True))
    original_execute = worker.execute_intent

    def failing(intent, **kwargs):
        artifact = original_execute(intent, **kwargs)
        return replace(
            artifact,
            result=replace(artifact.result, stop_reason=StopReason.MODEL_ERROR),
            summary=replace(artifact.summary, stop_reason=StopReason.MODEL_ERROR),
        )

    worker.execute_intent = failing
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert result.status.value == "failed"
        assert result.stop_reason.value == "worker_failed"
        assert worker.calls == ["B"]
        skipped = {
            item.intent_id: (item.reason, item.detail) for item in result.incomplete_work
        }
        assert skipped["A"] == ("permission_denied", "")
        # BUG-15 Astra 6.2 re-review: the independent-wave failure path records the same
        # "dependency not ready: <code>" detail as the ordinary gate; A never ran.
        assert skipped["C"] == ("input_unavailable", "dependency not ready: no_artifact")
    finally:
        manager.shutdown()


def test_approved_round_waits_for_declared_dependency_before_C(tmp_path):
    started, release = Event(), Event()
    manager, spec, docs, planner, worker = setup(tmp_path)
    original_decide = planner.decide
    planner.decide = lambda *args, **kwargs: replace(
        original_decide(*args, **kwargs), permission_requests=(), permission_intents={}
    )
    original_execute = worker.execute_intent

    def hold_A(intent, **kwargs):
        if intent.id == "A":
            started.set()
            assert release.wait(2)
        return original_execute(intent, **kwargs)

    worker.execute_intent = hold_A
    try:
        manager.start_run(spec, run_id="run", documents=docs, background=True)
        assert started.wait(2)
        assert "C" not in worker.calls
        release.set()
        result = manager.wait("run", timeout_s=3)
        assert result.status.value == "completed"
        assert worker.calls.count("C") == 1
        assert worker.instructions["C"] == "C instructions"
        assert "Verified prerequisite outputs" not in worker.instructions["C"]
        assert worker.prerequisites["C"] == (("A", "text\nA\n"),)
        assert "A" not in worker.prerequisites and "B" not in worker.prerequisites
    finally:
        release.set()
        manager.shutdown()


def test_recovered_A_failure_keeps_C_input_unavailable(tmp_path):
    manager, spec, docs, planner, worker = setup(tmp_path)
    original_execute = worker.execute_intent

    def fail_A(intent, **kwargs):
        artifact = original_execute(intent, **kwargs)
        if intent.id == "A":
            return replace(
                artifact,
                result=replace(artifact.result, stop_reason=StopReason.MODEL_ERROR),
                summary=replace(artifact.summary, stop_reason=StopReason.MODEL_ERROR),
            )
        return artifact

    worker.execute_intent = fail_A
    try:
        manager.start_run(spec, run_id="run", documents=docs)
        result = manager.get_result("run")
        assert worker.calls == ["B", "A"]
        assert any(
            item.intent_id == "C" and item.reason == "input_unavailable"
            for item in result.incomplete_work
        )
        receipts, _events, decision = public_evidence(tmp_path, "run")
        assert [row[0] for row in receipts] == ["B"]
        assert decision["unfinished"] == ["work_A"]
    finally:
        manager.shutdown()


@pytest.mark.parametrize(
    "change,comparison",
    [
        ({"max_calls": 1}, "narrower"),
        ({"max_calls": 2}, "unchanged"),
        ({"max_calls": 3}, "changed_or_unverified"),
        ({"url": "https://allowed.test/elsewhere"}, "changed_or_unverified"),
    ],
)
def test_postrun_private_revision_receipt_cannot_grant_or_mutate_db(
    tmp_path,
    monkeypatch,
    capsys,
    change,
    comparison,
):
    manager, spec, docs, planner, worker = setup(tmp_path, max_revisions=0)
    manager.start_run(spec, run_id="run", documents=docs)
    manager.shutdown()
    db_path = tmp_path / "run" / NAME
    before = db_path.read_bytes()
    original = {
        "tool": "http_request",
        "method": "GET",
        "url": "https://allowed.test/a?token=PRIVATE_MARKER",
        "max_calls": 2,
    }
    original_hash = hashlib.sha256(
        json.dumps(original, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    events = RunDB(db_path).events("run")
    denial_seq = next(item["seq"] for item in events if item["event"] == "permission_decision")
    planner.revision = {**original, **change}
    draft = prepare_revision(
        planner,
        tmp_path / "run" / ".permission-review.jsonl",
        run_id="run",
        denial_seq=denial_seq,
        request_index=0,
        intent_id="A",
    )
    assert draft["source"]["original_hash"] == original_hash
    assert planner.revision_calls == 1
    draft_path = tmp_path / "draft.json"
    draft_path.write_text(json.dumps(draft))

    class Terminal(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdin", Terminal("y\n"))
    args = [
        str(draft_path),
        "--revision",
        "--private-record",
        str(tmp_path / "run" / ".permission-review.jsonl"),
        "--archive",
        str(db_path),
    ]
    assert review_main(args) == 0
    captured = capsys.readouterr()
    receipt = json.loads(captured.out)
    assert receipt["comparison"] == comparison
    assert receipt["review_status"] == "approved"
    assert receipt["source"]["denial_seq"] == denial_seq
    assert "PRIVATE_MARKER" not in captured.out + captured.err
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(captured.out)
    with pytest.raises(ConfigError):
        load_approvals(receipt_path)
    monkeypatch.setattr(sys, "stdin", Terminal("n\n"))
    assert review_main(args) == 1
    duplicate = json.loads(capsys.readouterr().out)
    assert duplicate["review_status"] == "denied"
    assert duplicate["candidate_hash"] == receipt["candidate_hash"]
    assert db_path.read_bytes() == before
    assert worker.calls == ["B"]


def test_postrun_revision_rejects_unsupported_candidate_field(tmp_path, monkeypatch, capsys):
    manager, spec, docs, planner, worker = setup(tmp_path, max_revisions=0)
    manager.start_run(spec, run_id="run", documents=docs)
    manager.shutdown()
    db_path = tmp_path / "run" / NAME
    before = db_path.read_bytes()
    private = tmp_path / "run" / ".permission-review.jsonl"
    denial_seq = next(
        item["seq"]
        for item in RunDB(db_path).events("run")
        if item["event"] == "permission_decision"
    )
    draft = prepare_revision(
        planner, private, run_id="run", denial_seq=denial_seq, request_index=0, intent_id="A"
    )
    draft["candidate"]["approval_ref"] = "FORGED"
    draft_path = tmp_path / "draft.json"
    draft_path.write_text(json.dumps(draft))
    assert (
        review_main(
            [
                str(draft_path),
                "--revision",
                "--private-record",
                str(private),
                "--archive",
                str(db_path),
            ]
        )
        == 2
    )
    assert "revision candidate needs exact" in capsys.readouterr().err
    assert db_path.read_bytes() == before
    assert worker.calls == ["B"]


@pytest.mark.parametrize(("outcome", "c_runs"), [("recovered", True), ("only_tool_errors", False)])
def test_recovery_depends_on_accepts_a_producer_that_recovered_from_a_tool_error(
    tmp_path, outcome, c_runs,
):
    """BUG-15: the approved recovery wave readies C on A's completion, not on A's zero tool
    errors; an A whose every call failed still holds C back with a concise reason."""
    manager, spec, docs, _planner, worker = setup(tmp_path)
    plain = worker.execute_intent
    activities = {
        "recovered": (
            ToolActivitySummary("c0", "http_request", ToolStatus.ERROR, preview="lease expired"),
            ToolActivitySummary("c1", "http_request", ToolStatus.OK),
        ),
        "only_tool_errors": (
            ToolActivitySummary("c0", "http_request", ToolStatus.ERROR, preview="refused"),
        ),
    }[outcome]

    def execute(intent, **kwargs):
        artifact = plain(intent, **kwargs)
        if intent.id != "A":
            return artifact
        return replace(artifact, summary=replace(
            artifact.summary, tool_activities=activities, tool_error_count=1,
        ))

    worker.execute_intent = execute
    try:
        manager.start_run(spec, run_id="run", documents=docs, background=True)
        manager.wait("run", timeout_s=3)
        result = manager.get_result("run")
    finally:
        manager.shutdown()
    assert ("C" in worker.calls) is c_runs
    assert worker.calls[:2] == ["B", "A"]
    skipped = [(w.reason, w.detail) for w in result.incomplete_work if w.intent_id == "C"]
    if c_runs:
        assert worker.prerequisites["C"] == (("A", "text\nA\n"),)
        assert skipped == []
    else:
        assert skipped == [("input_unavailable", "dependency not ready: only_tool_errors")]


def test_recovery_fail_fast_records_why_the_dependent_was_not_ready(tmp_path):
    """BUG-15 review: when the approved recovery wave fails fast on A, the dependent C is
    input_unavailable with the same "dependency not ready: <code>" detail as the ordinary
    gate, not a bare reason."""
    manager, spec, docs, _planner, worker = setup(tmp_path)
    spec = replace(spec, constraints=replace(spec.constraints, stop_on_worker_failure=True))
    plain = worker.execute_intent

    def execute(intent, **kwargs):
        artifact = plain(intent, **kwargs)
        if intent.id != "A":
            return artifact
        return replace(
            artifact,
            result=replace(artifact.result, stop_reason=StopReason.MODEL_ERROR),
            summary=replace(artifact.summary, stop_reason=StopReason.MODEL_ERROR),
        )

    worker.execute_intent = execute
    try:
        manager.start_run(spec, run_id="run", documents=docs, background=True)
        manager.wait("run", timeout_s=3)
        result = manager.get_result("run")
    finally:
        manager.shutdown()
    assert result.stop_reason.value == "worker_failed"
    assert worker.calls == ["B", "A"]
    skipped = [(w.reason, w.detail) for w in result.incomplete_work if w.intent_id == "C"]
    assert skipped == [("input_unavailable", "dependency not ready: stopped:model_error")]
