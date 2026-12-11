"""ENH-07 worker pre-exit deterministic format & evidence gate (agent_loop).

Contract protected here, owned by `AgentLoop` (src/base_harness/loop/agent_loop.py):
- A tier-aware worker whose model-authored PASS/FAIL (report_finding / report_review) the host
  would publish as REVIEW for a repairable evidence or format reason gets exactly one repair
  turn with host feedback, when at least one step and one tool call remain. The repair turn is
  one model call: only its report calls run, then the worker ends (no new traffic, no second
  model call), still COMPLETED with the closing reply it had given.
- The feedback and the guard events name host-derived values only: finding ordinals, report
  tool names, reason codes, fixed field pointers and call IDs the host recorded as this
  worker's evidence that hold no text the worker saw elsewhere. Never a quote, response
  content, or a model-written check / target / call ID / pointer (a copied token or secret).
- A defect counts as repaired only by a later admitted report of the same claim; an unrelated
  clean finding repairs nothing.
- Everything else exits exactly as before: a clean finding, no finding, a deterministic verifier
  finding, a non-repairable code, a legacy (non-tier-aware) loop, or no budget left. The gate
  never costs a model call there and never grants a second repair turn.
Observable failure if broken: a worker loops on repairs, overspends its budget, leaks target
data into the conversation, or silently publishes a demoted REVIEW it could have fixed.
"""

from __future__ import annotations

import json
from dataclasses import asdict, replace

import pytest

from base_harness.config import LoopLimits
from base_harness.errors import ModelError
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

    def __init__(self, findings: dict[str, Finding], outputs: dict[str, str] | None = None):
        self.findings = findings
        self.outputs = outputs or {}

    def execute(self, call, context):
        finding = self.findings.get(call.id)
        if finding is None:
            return ToolResult(call.id, call.name, ToolStatus.OK, self.outputs.get(call.id, "ok"))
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


def _run(responses, findings, *, limits=LIMITS, policy=GENERAL, records=RECORDS, outputs=None,
         **loop_kw):
    model = ScriptedClient(responses)
    sink = _Sink()
    kwargs = {"assurance_policy": policy, "evidence_lookup": records.get} if policy else {}
    executor = _Executor(findings, outputs)
    loop = AgentLoop(model, _Catalog(), executor, sink, limits, **kwargs, **loop_kw)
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
        # "ghost" is model-written and never recorded by the host: named by position only.
        (UNLINKED, EVIDENCE_NOT_LINKED, "evidence #1 is not a successful, complete call"),
        (NOT_FOUND, WITNESS_NOT_ADMISSIBLE, "call_id h1: the quote was not found verbatim in "
                                            "/response/body/text"),
    ],
)
def test_defective_finding_gets_one_repair_turn_and_the_repair_is_admitted(
    defective, code, hint
) -> None:
    responses = [_http(), _report("f1"), _stop(), _report("f2"), _stop("unreachable")]
    result, sink, model = _run(responses, {"f1": defective, "f2": CLEAN})

    # One extra model call for the corrected report; the worker then ends with the closing
    # reply it had already given. No closing-reply turn, nothing more.
    assert len(model.calls) == 4 and result.steps == 4
    assert result.stop_reason is StopReason.COMPLETED and result.final_text == "done"
    assert [(a.assurance_tier, a.reason_code) for a in result.assessments] == [
        ("unassessed", code), ("llm_assessed", EVIDENCE_ADMITTED),
    ]
    # The worker's findings stay as produced; the earlier record is not edited.
    assert result.findings == (defective, CLEAN)

    (feedback,) = _feedback(model)
    assert model.calls[3][0][-1].content == feedback  # the repair request is the latest turn
    assert f"finding 1 (report_finding, FAIL) -> {code}" in feedback
    assert hint in feedback
    assert "HTTP captures this worker can cite: h1" in feedback
    # Never target data, the model's quote or the claimed URL.
    for leaked in (SECRET, "4111", "TOPSECRET", "alice", TARGET, "Card number exposed"):
        assert leaked not in feedback

    requested, outcome = sink.gate()
    assert requested == {
        "kind": GATE, "action": "repair_requested", "step": 3, "model_findings": 1,
        "defects": [{"finding_index": 0, "producer_tool": "report_finding",
                     "reason_code": code,
                     "evidence_call_ids": [] if defective is UNLINKED else ["h1"]}],
        "steps_left": 5, "tool_calls_left": 18,
    }
    assert outcome["action"] == "exit_after_repair" and outcome["repaired"] is True
    assert (outcome["new_model_findings"], outcome["new_admitted"], outcome["defects"]) == (
        1, 1, [],
    )
    assert outcome["repairs"] == [{"finding_index": 0, "reason_code": code, "repaired": True,
                                   "repair_finding_index": 1}]
    assert outcome["rejected_calls"] == 0
    assert outcome["stop_reason"] is StopReason.COMPLETED and outcome["granted_at_step"] == 3


def test_worker_still_defective_after_its_repair_turn_exits_without_a_second_one() -> None:
    # The script would let a looping gate run on; only four responses may be consumed.
    responses = [_http(), _report("f1"), _stop(), _report("f2"), _stop("still"),
                 _report("f3"), _stop("unreachable")]
    result, sink, model = _run(responses, {"f1": NO_WITNESS, "f2": NO_WITNESS, "f3": CLEAN})

    assert len(model.calls) == 4
    assert result.stop_reason is StopReason.COMPLETED and result.final_text == "done"
    assert len(_feedback(model)) == 1  # the feedback stays in history but is never re-issued
    requested, outcome = sink.gate()
    assert requested["action"] == "repair_requested"
    assert outcome["action"] == "exit_after_repair" and outcome["repaired"] is False
    assert outcome["defects"] == [{"finding_index": 1, "producer_tool": "report_finding",
                                   "reason_code": WITNESS_NOT_ADMISSIBLE,
                                   "evidence_call_ids": ["h1"]}]
    assert outcome["repairs"] == [{"finding_index": 0, "reason_code": WITNESS_NOT_ADMISSIBLE,
                                   "repaired": False, "repair_finding_index": None}]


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


def _executed(sink: _Sink) -> list[str]:
    return [d["call_id"] for e, d in sink.events if e == EventType.TOOL_CALL]


# --- Review of ecb7860 (Astra 6.2): each test below fails on ecb7860 and passes after. ---


def test_repair_turn_is_one_model_call_and_runs_only_its_report_calls() -> None:
    # On ecb7860 a grant reopened ordinary tool execution: this script would have let the
    # worker send new traffic and spend five more model calls before stopping.
    repair = _calls(ToolCall("h9", "http_request", {"url": TARGET}),
                    ToolCall("f2", "report_finding", {}))
    responses = [_http(), _report("f1"), _stop(), repair, _http("h3"), _http("h4"),
                 _http("h5"), _report("f3"), _stop("late")]
    result, sink, model = _run(responses, {"f1": NO_WITNESS, "f2": CLEAN, "f3": CLEAN})

    assert len(model.calls) == 4 and result.steps == 4
    assert result.stop_reason is StopReason.COMPLETED and not result.error
    assert result.final_text == "done"  # the closing reply given before the feedback
    # Only the report ran in the repair turn; the new request was answered as skipped.
    assert _executed(sink) == ["h1", "f1", "f2"] and result.tool_calls == 3
    assert result.findings == (NO_WITNESS, CLEAN)
    outcome = sink.gate()[-1]
    assert (outcome["action"], outcome["rejected_calls"], outcome["repaired"]) == (
        "exit_after_repair", 1, True,
    )


def test_repair_turn_fits_in_the_last_step() -> None:
    # One step left is enough for the one repair call; the run still never exceeds max_steps.
    limits = LoopLimits(max_steps=4, max_tool_calls=20, repeat_call_limit=50)
    responses = [_http(), _report("f1"), _stop(), _report("f2"), _stop("unreachable")]
    result, sink, model = _run(responses, {"f1": NO_WITNESS, "f2": CLEAN}, limits=limits)

    assert len(model.calls) == 4 and result.steps == 4
    assert result.stop_reason is StopReason.COMPLETED
    assert [d["action"] for d in sink.gate()] == ["repair_requested", "exit_after_repair"]
    assert sink.gate()[0]["steps_left"] == 1 and sink.gate()[-1]["repaired"] is True


@pytest.mark.parametrize(
    "repair",
    [
        ModelResponse(Message("assistant", ""), FinishReason.REFUSAL),
        # A cut-off turn: its (possibly incomplete) report call is not run, not retried.
        ModelResponse(Message("assistant", tool_calls=(ToolCall("f2", "report_finding", {}),)),
                      FinishReason.LENGTH),
        ModelError("provider unavailable", retryable=True),
    ],
    ids=["refusal", "length", "model-error"],
)
def test_repair_turn_that_fails_ends_the_finished_worker_without_another_call(repair) -> None:
    responses = [_http(), _report("f1"), _stop(), repair, _report("f2"), _stop("late")]
    result, sink, model = _run(responses, {"f1": NO_WITNESS, "f2": CLEAN})

    assert len(model.calls) == 4
    assert result.stop_reason is StopReason.COMPLETED and not result.error
    assert result.final_text == "done" and result.findings == (NO_WITNESS,)
    assert _executed(sink) == ["h1", "f1"]
    assert sink.gate()[-1]["action"] == "exit_after_repair"
    assert sink.gate()[-1]["repaired"] is False


def test_model_written_identifiers_and_copied_tokens_never_reach_feedback_or_events() -> None:
    # h1's response carries SECRET. The worker then copies it into a request's call ID (which
    # the host records), into its report call ID, and into the finding's check, target, an
    # unrecorded evidence call_id and a field pointer. On ecb7860 the report call ID went
    # into the guard event and the check, the unrecorded call_id and the pointer into the
    # feedback.
    copied = f"c-{SECRET}"
    finding = Finding(
        check=SECRET, verdict=Verdict.FAIL, title="t", target=f"{TARGET}&k={SECRET}",
        rationale="r", reason_code="DATA_EXPOSED",
        evidence=(
            EvidenceRef(copied),
            EvidenceRef(SECRET, field="/response/body/text", quote='"card": "4111"'),
            EvidenceRef("h1", field=f"/response/{SECRET}", quote="nope"),
        ),
    )
    responses = [_http(), _http(copied), _report(f"r-{SECRET}"), _stop(),
                 _report(f"r2-{SECRET}"), _stop()]
    result, sink, model = _run(responses, {f"r-{SECRET}": finding, f"r2-{SECRET}": CLEAN},
                               outputs={"h1": BODY})

    (feedback,) = _feedback(model)
    requested, outcome = sink.gate()
    assert requested["action"] == "repair_requested"
    events = json.dumps(sink.gate(), default=str)
    for leaked in (SECRET, "SECRET", "9f2c", "4111", "nope"):
        assert leaked not in feedback and leaked not in events
    # Host-recorded, unscreened IDs are still named, so the worker knows what to cite.
    assert requested["defects"][0]["evidence_call_ids"] == ["h1"]
    assert "evidence #1" in feedback and "evidence #2" in feedback and "call_id h1" in feedback
    assert "HTTP captures this worker can cite: h1\n" in feedback


def test_copied_token_screen_catches_a_token_split_across_separators() -> None:
    # Only a separator-delimited stretch of the token is copied ("SECRET-9f2c"): still screened.
    copied = "x-SECRET-9f2c"
    responses = [_http(), _http(copied), _report("f1"), _stop(), _stop()]
    finding = _finding(EvidenceRef(copied), EvidenceRef("h1"))
    result, sink, model = _run(responses, {"f1": finding}, outputs={"h1": BODY})

    (feedback,) = _feedback(model)
    assert "SECRET" not in feedback and "SECRET" not in json.dumps(sink.gate(), default=str)
    assert sink.gate()[0]["defects"][0]["evidence_call_ids"] == ["h1"]


UNRELATED = _finding(EvidenceRef("h1", field="/response/body/text", quote='"card": "4111"'),
                     check="information-disclosure")


@pytest.mark.parametrize(
    ("repair", "repaired"),
    [
        (UNRELATED, False),  # another check: on ecb7860 this counted as the repair
        (replace(CLEAN, target=f"{ORIGIN}/other"), False),  # same check, another claim
        (CLEAN, True),
    ],
    ids=["unrelated-check", "other-target", "same-claim"],
)
def test_repair_is_credited_only_to_the_defective_finding_it_reports_again(
    repair, repaired
) -> None:
    responses = [_http(), _report("f1"), _stop(), _report("f2"), _stop()]
    result, sink, model = _run(responses, {"f1": NO_WITNESS, "f2": repair})

    assert result.assessments[1].assurance_tier == "llm_assessed"  # the new report is clean
    outcome = sink.gate()[-1]
    assert (outcome["new_admitted"], outcome["defects"]) == (1, [])
    assert outcome["repaired"] is repaired
    assert outcome["repairs"] == [{
        "finding_index": 0, "reason_code": WITNESS_NOT_ADMISSIBLE, "repaired": repaired,
        "repair_finding_index": 1 if repaired else None,
    }]


def test_one_repair_report_cannot_repair_two_defects() -> None:
    other = _finding(EvidenceRef("h1"), check="information-disclosure")
    responses = [_http(), _report("f1"), _report("f2"), _stop(), _report("f3"), _stop()]
    result, sink, model = _run(responses, {"f1": NO_WITNESS, "f2": other, "f3": CLEAN})

    outcome = sink.gate()[-1]
    assert [r["repaired"] for r in outcome["repairs"]] == [True, False]
    assert outcome["repaired"] is False
