"""Reflected form POST XSS proof settles only in the verifier's exact four-call shape.

The shape is the one `xss_verify_reflected` (form_body) writes and `AgentLoop`
attests: baseline POST, probe POST, baseline browser POST, probe browser POST.
"""

import json

import pytest

from base_harness.settlement import SettlementStore
from base_harness.types import (
    EvidenceRef,
    EvidenceSnapshot,
    Finding,
    IntentExecutionSummary,
    ObjectiveSpec,
    RunResult,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    VerifiedXssExecution,
    WorkerExecutionArtifact,
)

RUN = "run-xss-post"
WORKER = "worker-1"
TARGET = "https://example.test/search"
REFS = ("baseline", "probe", "control", "browser")
FORM = {
    "marker-src": "http_request", "baseline": "xss_send_marker_post", "plan": "xss_probe_plan",
    "probe": "xss_send_planned_post", "control": "xss_browser_probe_post",
    "browser": "xss_browser_probe_post", "verify": "xss_verify_reflected",
}
RAW = {**FORM, "baseline": "http_send"}
RAW_BOTH = {**FORM, "baseline": "http_send", "probe": "http_send"}
ORDER = ("marker-src", "baseline", "plan", "probe", "control", "browser", "verify")


def _finding(refs=REFS):
    return Finding(
        check="xss", verdict=Verdict.FAIL, title="반사형 XSS POST 점검", target=TARGET,
        rationale="browser", evidence=tuple(EvidenceRef(ref) for ref in refs),
        reason_code="XSS_BROWSER_EXECUTION",
    )


def _settle(
    tmp_path, tools=FORM, *, order=ORDER, refs=REFS, verifier_tool="xss_verify_reflected",
    tx_runs=None, snapshot_worker=WORKER, http_ids=("baseline", "probe"),
):
    finding = _finding(refs)
    proof = VerifiedXssExecution("verify", verifier_tool, 0, tuple(refs))
    result = RunResult(
        WORKER, "XSS", StopReason.COMPLETED, "done", (finding,), 1, len(order), "", "",
        verified_xss_executions=(proof,),
    )
    activities = tuple(
        ToolActivitySummary(call_id, tools[call_id], ToolStatus.OK) for call_id in order
    )
    summary = IntentExecutionSummary(
        "intent-1", WORKER, 1, "check", TARGET, StopReason.COMPLETED, "done", 1, len(order),
        tool_activities=activities, findings=(finding,),
        evidence_ids=tuple(call_id for call_id in order if call_id != "verify"), progressed=True,
    )
    tx_runs = tx_runs or {}
    transactions = {
        call_id: {
            "run_id": tx_runs.get(call_id, WORKER), "transaction_id": call_id,
            "request": {"method": "POST", "url": TARGET},
        }
        for call_id in http_ids
    }
    artifact = WorkerExecutionArtifact(
        "intent-1", WORKER, result, "", "", summary=summary, masked_transactions=transactions,
    )
    snapshots = tuple(
        EvidenceSnapshot(
            f"snap-{call_id}", RUN, "intent-1", snapshot_worker, call_id,
            call_id if call_id in http_ids else "", finding.check, finding.target,
        )
        for call_id in refs
    )
    spec = ObjectiveSpec("Confirm browser XSS", metadata={"goal_kind": "xss_execution"})
    tmp_path.mkdir(parents=True, exist_ok=True)
    store = SettlementStore(tmp_path / "settlement.sqlite3")
    store.start(RUN, spec.criteria)
    store.collect_outputs(RUN, spec.criteria, {artifact.intent_id: artifact}, snapshots)
    return store.settle(RUN, "completed", "planner_completed")["objective_outcome"]


@pytest.mark.parametrize("tools", [FORM, RAW, RAW_BOTH], ids=["form-marker", "raw-http-send",
                                                               "raw-both-http-send"])
def test_reflected_form_post_chain_settles(tmp_path, tools):
    assert _settle(tmp_path, tools) == "achieved"


@pytest.mark.parametrize(
    "kwargs",
    [
        # one browser observation only: the verifier never attests that as a FAIL
        {"refs": ("baseline", "probe", "browser")},
        # positional roles swapped: observations before sends, baseline and probe flipped
        {"refs": ("control", "browser", "baseline", "probe")},
        {"refs": ("probe", "baseline", "control", "browser")},
        {"refs": ("baseline", "probe", "browser", "control")},
        # browser observations executed in the opposite order to their roles
        {"order": ("marker-src", "baseline", "plan", "probe", "browser", "control", "verify")},
        # observation taken before the probe POST existed
        {"order": ("marker-src", "baseline", "plan", "control", "probe", "browser", "verify")},
        # verifier recorded before its evidence
        {"order": ("marker-src", "baseline", "plan", "probe", "control", "verify", "browser")},
        # marker tool in the probe role, planned tool in the baseline role
        {"tools": {**FORM, "baseline": "xss_send_planned_post", "probe": "xss_send_marker_post"}},
        # a GET helper is not a POST send
        {"tools": {**FORM, "baseline": "http_request"}},
        # a GET browser probe is not a POST observation
        {"tools": {**FORM, "control": "xss_browser_probe"}},
        # POST observations proving a non-reflected verifier
        {"verifier_tool": "xss_verify_stored_generic"},
        {"verifier_tool": "xss_verify_dom"},
        # HTTP evidence recorded by another worker run
        {"tx_runs": {"probe": "worker-2"}},
        {"http_ids": ("baseline",)},
        # snapshots from another worker run
        {"snapshot_worker": "worker-2"},
    ],
)
def test_malformed_post_proof_stays_incomplete(tmp_path, kwargs):
    assert _settle(tmp_path, **kwargs) == "incomplete"


def test_get_reflected_chain_still_needs_exactly_one_get_observation(tmp_path):
    get_tools = {
        "marker-src": "http_request", "baseline": "http_request", "plan": "xss_probe_plan",
        "probe": "http_request", "control": "xss_browser_probe",
        "browser": "xss_browser_probe", "verify": "xss_verify_reflected",
    }
    order = ("baseline", "probe", "browser", "verify")
    assert _settle(
        tmp_path / "one", get_tools, order=order, refs=("baseline", "probe", "browser"),
    ) == "achieved"
    # two GET observations, or a POST observation mixed into a GET chain, stay rejected
    assert _settle(tmp_path / "two", get_tools) == "incomplete"
    assert _settle(
        tmp_path / "mixed", {**get_tools, "browser": "xss_browser_probe_post"},
        order=order, refs=("baseline", "probe", "browser"),
    ) == "incomplete"


def test_stored_generic_post_chain_settles_unchanged(tmp_path):
    tools = {
        "read0": "http_request", "write": "http_send", "read1": "http_request",
        "observe": "xss_browser_observe_stored_generic", "verify": "xss_verify_stored_generic",
    }
    order = ("read0", "write", "read1", "observe", "verify")
    refs = ("read0", "write", "read1", "observe")
    assert _settle(
        tmp_path, tools, order=order, refs=refs, verifier_tool="xss_verify_stored_generic",
        http_ids=("read0", "write", "read1"),
    ) == "achieved"


def test_real_agent_loop_form_post_proof_settles(tmp_path):
    """The verifier's own recorded evidence (real registry, loop and store) settles."""
    from tests.test_xss_post_harness_integration import _run

    result, _, _, events, tx_path, _ = _run(tmp_path, approve=True)
    (proof,) = result.verified_xss_executions
    assert proof.evidence_call_ids == REFS
    activities = tuple(
        ToolActivitySummary(row["data"]["call_id"], row["data"]["name"],
                            ToolStatus(row["data"]["status"]))
        for row in events if row["event"] == "tool_result"
    )
    finding = result.findings[proof.finding_index]
    transactions = {
        record["transaction_id"]: record
        for record in map(json.loads, tx_path.read_text().splitlines())
    }
    summary = IntentExecutionSummary(
        "intent-1", result.run_id, 1, "check", finding.target, StopReason.COMPLETED,
        "done", 1, len(activities), tool_activities=activities, findings=result.findings,
        evidence_ids=tuple(item.call_id for item in activities if item.call_id != "verify"),
        progressed=True,
    )
    artifact = WorkerExecutionArtifact(
        "intent-1", result.run_id, result, "", "", summary=summary,
        masked_transactions=transactions,
    )
    snapshots = tuple(
        EvidenceSnapshot(
            f"snap-{call_id}", RUN, "intent-1", result.run_id, call_id,
            call_id if call_id in transactions else "", finding.check, finding.target,
        )
        for call_id in proof.evidence_call_ids
    )
    spec = ObjectiveSpec("Confirm browser XSS", metadata={"goal_kind": "xss_execution"})
    store = SettlementStore(tmp_path / "settlement.sqlite3")
    store.start(RUN, spec.criteria)
    store.collect_outputs(RUN, spec.criteria, {"intent-1": artifact}, snapshots)
    assert store.settle(RUN, "completed", "planner_completed")["objective_outcome"] == "achieved"
