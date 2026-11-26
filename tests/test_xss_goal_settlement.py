"""The UI XSS goal needs a verifier attestation, not a model-written FAIL."""

import json
from dataclasses import asdict

import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits
from base_harness.engine import ExplorationEngine
from base_harness.loop import AgentLoop
from base_harness.server.api import _serialize_result
from base_harness.settlement import SettlementStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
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
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolResult,
    ToolStatus,
    Verdict,
    VerifiedXssExecution,
    WorkerExecutionArtifact,
)


def _finding(verdict=Verdict.FAIL, reason="XSS_BROWSER_EXECUTION"):
    return Finding(
        check="reflected_xss",
        verdict=verdict,
        title="Browser XSS probe",
        target="https://example.test/search?q=probe",
        rationale="Browser observation",
        evidence=tuple(EvidenceRef(call_id) for call_id in ("base", "probe", "browser")),
        reason_code=reason,
    )


def _artifact(finding, *, proof=True, worker_id="worker-1"):
    attestations = (
        VerifiedXssExecution("verify", "xss_verify_reflected", 0, ("base", "probe", "browser")),
    ) if proof else ()
    result = RunResult(
        worker_id, "XSS check", StopReason.COMPLETED, "done", (finding,),
        1, 4, "", "", verified_xss_executions=attestations,
    )
    activities = tuple(
        ToolActivitySummary(call_id, name, ToolStatus.OK)
        for call_id, name in (
            ("base", "http_request"),
            ("probe", "http_request"),
            ("browser", "xss_browser_probe"),
            ("verify", "xss_verify_reflected"),
        )
    )
    summary = IntentExecutionSummary(
        "intent-1", worker_id, 1, "check", finding.target,
        StopReason.COMPLETED, "done", 1, 4,
        tool_activities=activities, findings=(finding,),
        evidence_ids=("base", "probe", "browser"), progressed=True,
    )
    transactions = {
        call_id: {"run_id": worker_id, "transaction_id": call_id}
        for call_id in ("base", "probe")
    }
    return WorkerExecutionArtifact(
        "intent-1", worker_id, result, "", "",
        summary=summary, masked_transactions=transactions,
    )


def _snapshots(run_id, finding, *, worker_id="worker-1"):
    return tuple(
        EvidenceSnapshot(
            f"snap-{call_id}", run_id, "intent-1", worker_id,
            call_id, call_id if call_id != "browser" else "",
            finding.check, finding.target,
        )
        for call_id in ("base", "probe", "browser")
    )


def _settle(tmp_path, finding, *, proof=True, worker_id="worker-1"):
    run_id = "run-xss"
    spec = ObjectiveSpec("Confirm browser XSS", metadata={"goal_kind": "xss_execution"})
    store = SettlementStore(tmp_path / "settlement.sqlite3")
    store.start(run_id, spec.criteria)
    artifact = _artifact(finding, proof=proof, worker_id=worker_id)
    store.collect_outputs(
        run_id, spec.criteria, {artifact.intent_id: artifact},
        _snapshots(run_id, finding),
    )
    return store.settle(run_id, "completed", "planner_completed")


def test_goal_kind_adds_required_verifier_criterion_only_for_xss():
    ordinary = ObjectiveSpec("Inspect XSS")
    goal = ObjectiveSpec("Inspect XSS", metadata={"goal_kind": "xss_execution"})
    assert ordinary.criteria.rules == ()
    assert len(goal.criteria.rules) == 1
    assert goal.criteria.rules[0].producer == "xss_verifier"


def test_xss_goal_rejects_custom_tool_registry(tmp_path):
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=_Model(), tools=())
    spec = ObjectiveSpec("Confirm XSS", metadata={"goal_kind": "xss_execution"})
    with pytest.raises(ValueError, match="built-in verifier tools"):
        harness._build_engine(
            spec, tmp_path, planner_model=None, revalidator=None, exporter=None
        )


@pytest.mark.parametrize(
    "finding,proof,outcome",
    [
        (_finding(), True, "achieved"),
        (_finding(), False, "incomplete"),  # model-authored FAIL alone is not proof
        (_finding(Verdict.REVIEW, "XSS_EVIDENCE_INCOMPLETE"), True, "incomplete"),
        (_finding(Verdict.PASS, "XSS_BROWSER_SAFE_RENDER"), True, "incomplete"),
    ],
)
def test_goal_requires_verified_fail_and_same_worker_evidence(
    tmp_path, finding, proof, outcome
):
    assert _settle(tmp_path, finding, proof=proof)["objective_outcome"] == outcome


def test_cross_worker_snapshot_does_not_satisfy_xss_goal(tmp_path):
    run_id = "run-xss"
    spec = ObjectiveSpec("Confirm browser XSS", metadata={"goal_kind": "xss_execution"})
    store = SettlementStore(tmp_path / "settlement.sqlite3")
    store.start(run_id, spec.criteria)
    finding = _finding()
    artifact = _artifact(finding)
    store.collect_outputs(
        run_id, spec.criteria, {artifact.intent_id: artifact},
        _snapshots(run_id, finding, worker_id="another-worker"),
    )
    decision = store.settle(run_id, "completed", "planner_completed")
    assert decision["objective_outcome"] == "incomplete"


def test_public_run_result_hides_internal_verifier_attestation():
    spec = ObjectiveSpec("Confirm XSS", metadata={"goal_kind": "xss_execution"})
    artifact = _artifact(_finding())
    result = EngineRunResult(
        "run-xss", spec, RunLifecycleStatus.COMPLETED,
        EngineStopReason.VERIFIED_GOAL_ACHIEVED, ExplorationState("run-xss"),
        worker_artifacts={artifact.intent_id: artifact},
    )
    payload = _serialize_result(result)
    assert "verified_xss_executions" not in payload["worker_artifacts"]["intent-1"]["result"]


class _Model:
    def __init__(self):
        self.calls = 0

    def complete(self, messages, tools):
        self.calls += 1
        if self.calls == 1:
            calls = (
                ToolCall("base", "http_request", {}),
                ToolCall("probe", "http_request", {}),
                ToolCall("browser", "xss_browser_probe", {}),
                ToolCall("verify", "xss_verify_reflected", {
                    "baseline_call_id": "base",
                    "probe_call_id": "probe",
                    "observation_call_id": "browser",
                }),
            )
            return ModelResponse(
                Message("assistant", "", tool_calls=calls), FinishReason.TOOL_CALLS
            )
        return ModelResponse(Message("assistant", "done"), FinishReason.STOP)


class _Catalog:
    def names(self):
        return ["http_request", "xss_browser_probe", "xss_verify_reflected"]

    def schemas(self):
        return []

    def get(self, name):
        return None


class _Executor:
    def __init__(self, *, synthetic=False):
        self.synthetic = synthetic

    def execute(self, call, context):
        if call.name == "xss_verify_reflected":
            finding = _finding()
            return ToolResult(
                call.id, call.name, ToolStatus.OK,
                json.dumps(asdict(finding)), findings=(finding,), synthetic=self.synthetic,
            )
        return ToolResult(call.id, call.name, ToolStatus.OK, "evidence")


class _Sink:
    def emit(self, *args, **kwargs):
        pass


@pytest.mark.parametrize(
    "trusted,synthetic,expected", [(False, False, 0), (True, True, 0), (True, False, 1)]
)
def test_agent_loop_attests_only_trusted_nonsynthetic_verifier(
    trusted, synthetic, expected
):
    loop = AgentLoop(
        _Model(), _Catalog(), _Executor(synthetic=synthetic), _Sink(),
        LoopLimits(max_steps=2, max_tool_calls=4), trusted_xss_verifiers=trusted,
    )
    result = loop.run("check")
    assert len(result.verified_xss_executions) == expected


def test_engine_stops_at_verified_xss_round_boundary(tmp_path):
    class Planner:
        def __init__(self):
            self.calls = 0

        def decide(self, spec, state, **kwargs):
            self.calls += 1
            if self.calls > 1:
                raise AssertionError("a verified goal must stop before the next planner round")
            intent = IntentTask("intent-1", "check", "XSS check", "inspect", (), 2, 4)
            return PlannerDecision(1, PlannerAction.CONTINUE, "check", (intent,))

    class Worker:
        def execute_intent(self, intent, *, run_id, round_index, **kwargs):
            return _artifact(_finding())

    planner = Planner()
    spec = ObjectiveSpec(
        "Confirm XSS", metadata={"goal_kind": "xss_execution"},
        constraints=RunConstraints(max_total_steps=20),
    )
    result = ExplorationEngine(planner, Worker()).run(
        spec, settlement_store=SettlementStore(tmp_path / "settlement.sqlite3")
    )
    assert planner.calls == 1
    assert result.stop_reason is EngineStopReason.VERIFIED_GOAL_ACHIEVED
    assert result.settlement["objective_outcome"] == "achieved"
