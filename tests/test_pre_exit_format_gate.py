"""ENH-07 worker pre-exit deterministic format & evidence gate (agent_loop).

Contract protected here, owned by `AgentLoop` (src/base_harness/loop/agent_loop.py):
- A tier-aware worker whose model-authored PASS/FAIL (report_finding / report_review) the host
  would publish as REVIEW for a repairable evidence or format reason gets exactly one repair
  turn with host feedback, when at least two steps and one tool call remain. The feedback names
  call IDs, field pointers and reason codes only, never a quote or response content.
- Everything else exits exactly as before: a clean finding, no finding, a deterministic verifier
  finding, a non-repairable code, a legacy (non-tier-aware) loop, or no budget left. The gate
  never costs a model call there and never grants a second repair turn.
Observable failure if broken: a worker loops on repairs, overspends its budget, leaks target
data into the conversation, or silently publishes a demoted REVIEW it could have fixed.
"""

from __future__ import annotations

import json
from dataclasses import asdict

import pytest

from base_harness.config import LoopLimits
from base_harness.loop import AgentLoop
from base_harness.model import ScriptedClient
from base_harness.types import (
    AssurancePolicy,
    EventType,
    EvidenceRef,
    Finding,
    FinishReason,
    Message,
    ModelResponse,
    StopReason,
    ToolCall,
    ToolResult,
    ToolStatus,
    Verdict,
)
from base_harness.verdict_tiers import (
    EVIDENCE_ADMITTED,
    EVIDENCE_NOT_LINKED,
    VERIFIER_OUTCOME_UNATTESTED,
    VERIFIER_REQUIRED,
    WITNESS_NOT_ADMISSIBLE,
    policy_from_requirements,
    producer_kind_for,
)
from base_harness.worker_profiles import VerifierRequirements

WORKER = "worker-1"
ORIGIN = "http://shop.example"
TARGET = f"{ORIGIN}/items?id=1"
SECRET = "sk-live-SECRET-9f2c"
BODY = json.dumps({"owner": "alice", "card": "4111", "token": SECRET})
GENERAL = AssurancePolicy(reserved_families=())
ALL_RESERVED = policy_from_requirements(VerifierRequirements())
LIMITS = LoopLimits(max_steps=8, max_tool_calls=20, repeat_call_limit=50)
GATE = "pre_exit_format_gate"
FEEDBACK = "[harness pre-exit check]"


def _record(call_id: str) -> dict:
    return {
        "transaction_id": call_id,
        "run_id": WORKER,
        "request": {"method": "GET", "url": TARGET, "headers": []},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "body": {"state": "captured", "text": BODY, "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


RECORDS = {"h1": _record("h1"), "h2": _record("h2")}


def _finding(*evidence: EvidenceRef, verdict=Verdict.FAIL, check="sensitive-data-exposure",
             **extra) -> Finding:
    return Finding(
        check=check, verdict=verdict, title="Card number exposed", target=TARGET,
        rationale="r", evidence=evidence, reason_code="DATA_EXPOSED", **extra,
    )


CLEAN = _finding(EvidenceRef("h1", field="/response/body/text", quote='"card": "4111"'))
NO_WITNESS = _finding(EvidenceRef("h1"))
UNLINKED = _finding(EvidenceRef("ghost", field="/response/body/text", quote='"card": "4111"'))
NOT_FOUND = _finding(EvidenceRef("h1", field="/response/body/text", quote="TOPSECRET-paraphrase"))


class _Catalog:
    def get(self, name):
        return None

    def names(self):
        return ["http_request", "report_finding"]

    def schemas(self):
        return []


class _Sink:
    def __init__(self):
        self.events: list[tuple[str, dict]] = []

    def emit(self, event, **data):
        self.events.append((event, data))

    def gate(self) -> list[dict]:
        return [d for e, d in self.events if e == EventType.GUARD and d.get("kind") == GATE]


class _Executor:
    """Each call ID maps to the finding its tool returns; any other call is a plain OK."""

    def __init__(self, findings: dict[str, Finding]):
        self.findings = findings

    def execute(self, call, context):
        finding = self.findings.get(call.id)
        if finding is None:
            return ToolResult(call.id, call.name, ToolStatus.OK, "ok")
        return ToolResult(call.id, call.name, ToolStatus.OK, json.dumps(asdict(finding)),
                          findings=(finding,))


def _calls(*calls: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def _stop(text: str = "done") -> ModelResponse:
    return ModelResponse(Message("assistant", text), FinishReason.STOP)


def _http(call_id: str = "h1") -> ModelResponse:
    return _calls(ToolCall(call_id, "http_request", {"url": TARGET}))


def _report(call_id: str, tool: str = "report_finding") -> ModelResponse:
    return _calls(ToolCall(call_id, tool, {}))


def _run(responses, findings, *, limits=LIMITS, policy=GENERAL, records=RECORDS, **loop_kw):
    model = ScriptedClient(responses)
    sink = _Sink()
    kwargs = {"assurance_policy": policy, "evidence_lookup": records.get} if policy else {}
    loop = AgentLoop(model, _Catalog(), _Executor(findings), sink, limits, **kwargs, **loop_kw)
    return loop.run("task", run_id=WORKER), sink, model


def _feedback(model: ScriptedClient) -> list[str]:
    """Gate feedback messages in the history the last model request carried."""
    if not model.calls:
        return []
    return [
        message.content
        for message in model.calls[-1][0]
        if message.role == "user" and message.content.startswith(FEEDBACK)
    ]


def test_clean_model_finding_exits_with_zero_extra_turns() -> None:
    result, sink, model = _run([_http(), _report("f1"), _stop()], {"f1": CLEAN})

    assert result.stop_reason is StopReason.COMPLETED
    assert [a.reason_code for a in result.assessments] == [EVIDENCE_ADMITTED]
    assert len(model.calls) == 3 and result.steps == 3
    assert sink.gate() == [] and _feedback(model) == []


@pytest.mark.parametrize(
    ("defective", "code", "hint"),
    [
        (NO_WITNESS, WITNESS_NOT_ADMISSIBLE, "call_id h1 is cited without field or quote"),
        (UNLINKED, EVIDENCE_NOT_LINKED, "call_id ghost is not a successful, complete call"),
        (NOT_FOUND, WITNESS_NOT_ADMISSIBLE, "call_id h1: the quote was not found verbatim in "
                                            "/response/body/text"),
    ],
)
def test_defective_finding_gets_one_repair_turn_and_the_repair_is_admitted(
    defective, code, hint
) -> None:
    responses = [_http(), _report("f1"), _stop(), _report("f2"), _stop("fixed")]
    result, sink, model = _run(responses, {"f1": defective, "f2": CLEAN})

    # One extra turn for the corrected report and one for the closing reply; nothing more.
    assert len(model.calls) == 5 and result.steps == 5
    assert result.stop_reason is StopReason.COMPLETED and result.final_text == "fixed"
    assert [(a.assurance_tier, a.reason_code) for a in result.assessments] == [
        ("unassessed", code), ("llm_assessed", EVIDENCE_ADMITTED),
    ]
    # The worker's findings stay as produced; the earlier record is not edited.
    assert result.findings == (defective, CLEAN)

    (feedback,) = _feedback(model)
    assert model.calls[3][0][-1].content == feedback  # the repair request is the latest turn
    assert f"finding 1 (report_finding call f1, check sensitive-data-exposure, FAIL) -> {code}" \
        in feedback
    assert hint in feedback
    assert "HTTP captures this worker can cite: h1" in feedback
    # Never target data, the model's quote or the claimed URL.
    for leaked in (SECRET, "4111", "TOPSECRET", "alice", TARGET, "Card number exposed"):
        assert leaked not in feedback

    requested, outcome = sink.gate()
    assert requested == {
        "kind": GATE, "action": "repair_requested", "step": 3, "model_findings": 1,
        "defects": [{"finding_index": 0, "producer_tool": "report_finding",
                     "producer_call_id": "f1", "reason_code": code}],
        "steps_left": 5, "tool_calls_left": 18,
    }
    assert outcome["action"] == "exit_after_repair" and outcome["repaired"] is True
    assert (outcome["new_model_findings"], outcome["new_admitted"], outcome["defects"]) == (
        1, 1, [],
    )
    assert outcome["stop_reason"] is StopReason.COMPLETED and outcome["granted_at_step"] == 3


def test_worker_still_defective_after_its_repair_turn_exits_without_a_second_one() -> None:
    # The script would let a looping gate run on; only five responses may be consumed.
    responses = [_http(), _report("f1"), _stop(), _report("f2"), _stop("still"),
                 _report("f3"), _stop("unreachable")]
    result, sink, model = _run(responses, {"f1": NO_WITNESS, "f2": NO_WITNESS, "f3": CLEAN})

    assert len(model.calls) == 5
    assert result.stop_reason is StopReason.COMPLETED and result.final_text == "still"
    assert len(_feedback(model)) == 1  # the feedback stays in history but is never re-issued
    requested, outcome = sink.gate()
    assert requested["action"] == "repair_requested"
    assert outcome["action"] == "exit_after_repair" and outcome["repaired"] is False
    assert outcome["defects"] == [{"finding_index": 1, "producer_tool": "report_finding",
                                   "producer_call_id": "f2",
                                   "reason_code": WITNESS_NOT_ADMISSIBLE}]


def test_worker_that_just_finishes_after_the_feedback_exits_normally() -> None:
    result, sink, model = _run([_http(), _report("f1"), _stop(), _stop("leave it")],
                               {"f1": NO_WITNESS})

    assert len(model.calls) == 4 and result.stop_reason is StopReason.COMPLETED
    assert [d["action"] for d in sink.gate()] == ["repair_requested", "exit_after_repair"]
    assert sink.gate()[-1]["new_model_findings"] == 0 and sink.gate()[-1]["repaired"] is False


@pytest.mark.parametrize(
    "limits",
    [
        # The stop is the last step: zero steps left.
        LoopLimits(max_steps=3, max_tool_calls=20, repeat_call_limit=50),
        # One step left is not enough for a report and a closing reply.
        LoopLimits(max_steps=4, max_tool_calls=20, repeat_call_limit=50),
        # Steps remain, the tool-call budget is spent.
        LoopLimits(max_steps=8, max_tool_calls=2, repeat_call_limit=50),
        # The finding limit is reached: no further finding may be recorded.
        LoopLimits(max_steps=8, max_tool_calls=20, repeat_call_limit=50, stop_after_findings=1),
    ],
)
def test_no_budget_left_exits_cleanly_without_exceeding_it(limits) -> None:
    responses = [_http(), _report("f1"), _stop(), _report("f2"), _stop()]
    result, sink, model = _run(responses, {"f1": NO_WITNESS, "f2": CLEAN}, limits=limits)

    assert result.stop_reason is StopReason.COMPLETED
    assert result.steps <= limits.max_steps and result.tool_calls <= limits.max_tool_calls
    assert _feedback(model) == [] and len(result.findings) == 1
    if limits.stop_after_findings:
        # The finding limit ends the run right after the report, before any stop decision.
        assert len(model.calls) == 2 and sink.gate() == []
    else:
        assert len(model.calls) == 3
        (skipped,) = sink.gate()
        assert skipped["action"] == "skipped_no_budget"
        assert skipped["defects"][0]["reason_code"] == WITNESS_NOT_ADMISSIBLE


@pytest.mark.parametrize("tool", ["sqlmap_sqli_scan", "xss_api_spa_verify", "bola_verify_case"])
def test_deterministic_verifier_findings_never_trigger_the_gate(tool) -> None:
    assert producer_kind_for(tool) == "verifier"
    check = {"sqlmap_sqli_scan": "sqli", "xss_api_spa_verify": "xss"}.get(tool, "bola")
    # An unattested verifier PASS/FAIL citing nothing the host can read: REVIEW, but the
    # verifier's own outcome is not the worker's wording to repair.
    finding = _finding(EvidenceRef("ghost"), check=check)
    result, sink, model = _run([_http(), _report("v1", tool), _stop()], {"v1": finding})

    assert [a.reason_code for a in result.assessments] == [VERIFIER_OUTCOME_UNATTESTED]
    assert len(model.calls) == 3 and sink.gate() == [] and _feedback(model) == []


def test_non_repairable_code_does_not_trigger_the_gate() -> None:
    xss = _finding(EvidenceRef("h1"), check="xss")
    result, sink, model = _run([_http(), _report("f1"), _stop()], {"f1": xss},
                               policy=ALL_RESERVED)

    assert [a.reason_code for a in result.assessments] == [VERIFIER_REQUIRED]
    assert len(model.calls) == 3 and sink.gate() == []


def test_review_and_already_self_repaired_findings_do_not_trigger_the_gate() -> None:
    review = _finding(EvidenceRef("h1"), verdict=Verdict.REVIEW)
    responses = [_http(), _report("f1"), _report("f2"), _report("f3"), _stop()]
    result, sink, model = _run(responses, {"f1": review, "f2": NO_WITNESS, "f3": CLEAN})

    # f2 was defective, but the worker reported the same check and target again (f3).
    assert [a.reason_code for a in result.assessments] == [
        "DATA_EXPOSED", WITNESS_NOT_ADMISSIBLE, EVIDENCE_ADMITTED,
    ]
    assert len(model.calls) == 5 and sink.gate() == []


@pytest.mark.parametrize("loop_kw", [{"policy": None}, {"pre_exit_format_gate": False}])
def test_legacy_or_disabled_loop_is_unchanged(loop_kw) -> None:
    result, sink, model = _run([_http(), _report("f1"), _stop()], {"f1": NO_WITNESS}, **loop_kw)

    assert result.stop_reason is StopReason.COMPLETED and len(model.calls) == 3
    assert sink.gate() == [] and _feedback(model) == []


def test_zero_finding_worker_is_unchanged() -> None:
    result, sink, model = _run([_http(), _stop()], {})

    assert result.findings == () and len(model.calls) == 2 and sink.gate() == []
