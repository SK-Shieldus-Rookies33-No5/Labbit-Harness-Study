"""A download goal requires a built-in verifier and a restored HTTP chain."""

import json
from dataclasses import asdict, replace

import pytest

from base_harness.config import LoopLimits
from base_harness.loop import AgentLoop
from base_harness.report.json_reporter import JsonReporter
from base_harness.run_db import RunDB
from base_harness.run_plan import load_experiment, run_experiment
from base_harness.server.api import _serialize_result
from base_harness.settlement import Criteria, SettlementStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    FinishReason,
    IntentExecutionSummary,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunLifecycleStatus,
    RunResult,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolResult,
    ToolStatus,
    Verdict,
    VerifiedFileDownloadExecution,
    WorkerExecutionArtifact,
)

BASE_URL = "https://example.test/download?file=normal.txt"
PROBE_URL = "https://example.test/download?file=../probe.txt"
RULE = {
    "rules": [{
        "artifact": "file_download_verified_chain", "kind": "csv", "required": True,
        "allow_empty": False, "columns": ["worker_run_id", "verifier_call_id"],
        "producer": "file_download_verifier",
    }],
}


def _finding(verdict=Verdict.FAIL):
    return Finding(
        check="file-download-path-traversal", verdict=verdict,
        title="Download verification", target=BASE_URL, rationale="Compared responses",
        evidence=tuple(EvidenceRef(cid) for cid in ("base", "probe", "restore")),
        reason_code=(
            "TRAVERSAL_TARGET_CONTENT_OBSERVED" if verdict is Verdict.FAIL
            else "TRAVERSAL_CONTENT_INCONCLUSIVE"
        ),
    )


def _artifact(*, proof=True, restored=True, worker_id="worker-1", finished=True,
              verdict=Verdict.FAIL):
    finding = _finding(verdict)
    attestations = (
        VerifiedFileDownloadExecution("verify", 0, ("base", "probe", "restore")),
    ) if proof else ()
    result = RunResult(
        worker_id, "Verify download", StopReason.COMPLETED if finished else StopReason.MAX_STEPS,
        "done", (finding,), 2, 6, "", "",
        verified_file_download_executions=attestations,
    )
    activities = tuple(
        ToolActivitySummary(cid, name, ToolStatus.OK)
        for cid, name in (
            ("base", "http_request"), ("find", "file_download_find_candidates"),
            ("plan", "file_download_plan"), ("probe", "http_request"),
            ("restore", "http_request"), ("verify", "file_download_verify"),
        )
    )
    summary = IntentExecutionSummary(
        "intent-1", worker_id, 1, "verify", BASE_URL,
        result.stop_reason, "done", 2, 6, tool_activities=activities,
        findings=(finding,), evidence_ids=("base", "probe", "restore"), progressed=True,
    )
    transactions = {
        cid: {
            "run_id": worker_id, "transaction_id": cid,
            "request": {"url": url}, "response": {"status": 200}, "execution": {},
        }
        for cid, url in (
            ("base", BASE_URL), ("probe", PROBE_URL),
            ("restore", BASE_URL if restored else PROBE_URL),
        )
    }
    return WorkerExecutionArtifact(
        "intent-1", worker_id, result, "", "", summary=summary,
        masked_transactions=transactions,
    )


def _snapshots(worker_id="worker-1", verdict=Verdict.FAIL):
    finding = _finding(verdict)
    return tuple(
        EvidenceSnapshot(
            f"snap-{cid}", "run-download", "intent-1", worker_id, cid, cid,
            finding.check, finding.target,
        )
        for cid in ("base", "probe", "restore")
    )


def _settle(tmp_path, artifact, snapshots=None):
    criteria = Criteria.parse(RULE)
    store = SettlementStore(tmp_path / "run.sqlite3")
    store.start("run-download", criteria)
    store.collect_outputs(
        "run-download", criteria, {artifact.intent_id: artifact},
        _snapshots() if snapshots is None else snapshots,
    )
    return store.settle("run-download", "completed", "planner_completed")


@pytest.mark.parametrize(
    "artifact,snapshots,expected",
    [
        (_artifact(), None, "achieved"),
        (_artifact(verdict=Verdict.REVIEW), _snapshots(verdict=Verdict.REVIEW), "incomplete"),
        (_artifact(proof=False), None, "incomplete"),
        (_artifact(restored=False), None, "incomplete"),
        (_artifact(finished=False), None, "incomplete"),
        (_artifact(), _snapshots("other-worker"), "incomplete"),
    ],
)
def test_download_criterion_requires_trusted_restored_same_worker_chain(
    tmp_path, artifact, snapshots, expected
):
    assert _settle(tmp_path, artifact, snapshots)["objective_outcome"] == expected


def test_cross_run_transaction_cannot_satisfy_download_criterion(tmp_path):
    artifact = _artifact()
    transactions = dict(artifact.masked_transactions)
    transactions["probe"] = {**transactions["probe"], "run_id": "other-worker"}
    artifact = replace(artifact, masked_transactions=transactions)
    assert _settle(tmp_path, artifact)["objective_outcome"] == "incomplete"


class _Model:
    def __init__(self):
        self.calls = 0

    def complete(self, messages, tools):
        self.calls += 1
        if self.calls == 1:
            calls = tuple(
                ToolCall(cid, name, args)
                for cid, name, args in (
                    ("base", "http_request", {"url": BASE_URL}),
                    ("find", "file_download_find_candidates", {}),
                    ("plan", "file_download_plan", {}),
                    ("probe", "http_request", {"url": PROBE_URL}),
                    ("restore", "http_request", {"url": BASE_URL}),
                    ("verify", "file_download_verify", {
                        "transaction_ids": ["base", "probe", "restore"],
                    }),
                )
            )
            return ModelResponse(
                Message("assistant", "", tool_calls=calls), FinishReason.TOOL_CALLS
            )
        return ModelResponse(Message("assistant", "done"), FinishReason.STOP)


class _Catalog:
    def names(self):
        return ["http_request", "file_download_find_candidates", "file_download_plan",
                "file_download_verify"]

    def schemas(self):
        return []

    def get(self, name):
        return None


class _Executor:
    def __init__(self, synthetic=False):
        self.synthetic = synthetic

    def execute(self, call, context):
        if call.name == "file_download_verify":
            finding = _finding()
            return ToolResult(
                call.id, call.name, ToolStatus.OK, json.dumps(asdict(finding)),
                findings=(finding,), synthetic=self.synthetic,
            )
        return ToolResult(call.id, call.name, ToolStatus.OK, "evidence")


class _Sink:
    def emit(self, *args, **kwargs):
        pass


@pytest.mark.parametrize(
    "trusted,synthetic,expected", [(False, False, 0), (True, True, 0), (True, False, 1)]
)
def test_agent_loop_attests_only_code_owned_download_verifier(trusted, synthetic, expected):
    loop = AgentLoop(
        _Model(), _Catalog(), _Executor(synthetic), _Sink(),
        LoopLimits(max_steps=2, max_tool_calls=6), trusted_file_download_verifiers=trusted,
    )
    result = loop.run("verify")
    assert len(result.verified_file_download_executions) == expected


def test_public_result_does_not_expose_internal_download_attestation():
    artifact = _artifact()
    spec = ObjectiveSpec("Verify a download", criteria=Criteria.parse(RULE))
    result = EngineRunResult(
        "run-download", spec, RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED, ExplorationState("run-download"),
        worker_artifacts={artifact.intent_id: artifact},
    )
    public = _serialize_result(result)
    published_result = public["worker_artifacts"]["intent-1"]["result"]
    assert "verified_file_download_executions" not in published_result
    report = json.loads(JsonReporter().render(artifact.result))
    assert "verified_file_download_executions" not in report["run"]


def test_file_download_profile_gets_auto_criteria_without_changing_objective(tmp_path):
    from base_harness.model.scripted import ScriptedClient

    config = {
        "schema_version": "experiment-1", "name": "download-proof",
        "auto_criteria": True,
        "objective": "Inspect one observed download on {base_url} with a verifier.",
        "target": {"base_url": "https://example.test/", "allowed_hosts": ["example.test"]},
        "output": {"dir": str(tmp_path / "runs")},
        "file_download": {"target_path": "/etc/passwd", "max_depth": 2,
                          "expected_markers": ["root:"]},
    }
    source = tmp_path / "experiment.json"
    source.write_text(json.dumps(config), encoding="utf-8")
    cfg = load_experiment(source)
    result = run_experiment(
        cfg, model=ScriptedClient([]), capture_model_exchanges=False,
        auto_approve_in_scope=True,
    )
    effective = json.loads(result.effective_config_path.read_text(encoding="utf-8"))
    assert effective["criteria_approval"] == "auto_proposed:file-download-verification-v1"
    assert effective["criteria"]["rules"][0]["producer"] == "file_download_verifier"
    assert effective["objective"] == config["objective"]
    decision = RunDB(result.run_dir / "run.sqlite3").outcome(result.run_id)
    assert decision["reason"] != "criteria_unspecified"
