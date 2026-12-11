"""BUG-16 immediate host admission feedback on report_finding (agent_loop).

Contract protected here, owned by `AgentLoop._admission_note` (src/base_harness/loop/agent_loop.py):
- In a tier-aware run, the tool message of a model report (report_finding / report_review) that
  proposed PASS/FAIL carries one host line saying whether the host admits it right now: either
  "admissible now as <verdict> (<tier>, <code>)", or "would be published as REVIEW (<code>)" with
  the missing-evidence or required-verifier guidance of that code. The worker reads it in the
  very next model request, instead of learning of the demotion only from the published ledger.
- The line is host-written: it sits outside the untrusted-output fence and names only
  host-generated values and fixed wording, never a model-written call ID, quote, check, target
  or response content.
- Nothing persisted changes: the tool result content, the FINDING event, the stored finding and
  the assessment are the same as without the note. A REVIEW, a verifier's finding, a non-report
  tool and a legacy (not tier-aware) loop get no line.
Observable failure if broken: a worker records FAIL, sees "finding recorded" and moves on, and
the claim is silently published as REVIEW (WITNESS_NOT_ADMISSIBLE, VERIFIER_REQUIRED, ...).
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
    ABSENCE_PASS_NOT_ADMISSIBLE,
    EVIDENCE_ADMITTED,
    EVIDENCE_NOT_LINKED,
    LLM_VERDICT_NOT_ADMITTED,
    MISSING_EVIDENCE_DECLARED,
    SUBJECT_MISMATCH,
    SUBJECT_UNRESOLVED,
    VERIFIER_OUTCOME_UNATTESTED,
    VERIFIER_REQUIRED,
    WITNESS_NOT_ADMISSIBLE,
    effective_finding,
    policy_from_requirements,
)
from base_harness.worker_profiles import VerifierRequirements

WORKER = "worker-1"
BOUNDARY = "bnd0bug16"
ORIGIN = "http://shop.example"
TARGET = f"{ORIGIN}/items?id=1"
SECRET = "sk-live-SECRET-9f2c"
BODY = json.dumps({"owner": "alice", "card": "4111", "token": SECRET})
GENERAL = AssurancePolicy(reserved_families=())
ALL_RESERVED = policy_from_requirements(VerifierRequirements())
STRICT = policy_from_requirements(
    VerifierRequirements(sqli=False, bola=False, xss=False, file_download=False),
    llm_admission="review_only",
)
LIMITS = LoopLimits(max_steps=8, max_tool_calls=20, repeat_call_limit=50)
NOTE = "[host admission]"
# Model-written text that must never reach the host line.
MARK = "INJECT-7f3a"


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


RECORDS = {"h1": _record("h1")}
QUOTE = EvidenceRef("h1", field="/response/body/text", quote='"card": "4111"')


def _finding(*evidence: EvidenceRef, verdict=Verdict.FAIL, check="sensitive-data-exposure",
             target=TARGET, **extra) -> Finding:
    return Finding(
        check=check, verdict=verdict, title="Card number exposed", target=target,
        rationale="r", evidence=evidence, reason_code="DATA_EXPOSED", **extra,
    )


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

    def of(self, kind: str) -> list[dict]:
        return [d for e, d in self.events if e == kind]


class _Executor:
    """Each call ID maps to the finding its tool returns; any other call is a plain OK."""

    def __init__(self, findings: dict[str, Finding]):
        self.findings = findings

    def execute(self, call, context):
        finding = self.findings.get(call.id)
        if finding is None:
            return ToolResult(call.id, call.name, ToolStatus.OK, "ok")
        return ToolResult(call.id, call.name, ToolStatus.OK, _content(finding),
                          findings=(finding,))


def _content(finding: Finding) -> str:
    return json.dumps(asdict(finding), sort_keys=True)


def _calls(*calls: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def _stop() -> ModelResponse:
    return ModelResponse(Message("assistant", "done"), FinishReason.STOP)


def _http() -> ModelResponse:
    return _calls(ToolCall("h1", "http_request", {"url": TARGET}))


def _report(tool: str = "report_finding", call_id: str = "f1") -> ModelResponse:
    return _calls(ToolCall(call_id, tool, {}))


def _run(finding: Finding, *, tool="report_finding", policy=GENERAL, gate=False):
    model = ScriptedClient([_http(), _report(tool), _stop(), _stop()])
    sink = _Sink()
    kwargs = {"assurance_policy": policy, "evidence_lookup": RECORDS.get} if policy else {}
    loop = AgentLoop(model, _Catalog(), _Executor({"f1": finding}), sink, LIMITS,
                     pre_exit_format_gate=gate, **kwargs)
    result = loop.run("task", run_id=WORKER, boundary=BOUNDARY)
    return result, sink, model


def _tool_message(model: ScriptedClient, call_id: str = "f1") -> tuple[int, str]:
    """The first model request that carries the tool message of call_id, and that message."""
    for index, (messages, _tools) in enumerate(model.calls):
        for message in messages:
            if message.role == "tool" and message.tool_call_id == call_id:
                return index, message.content
    raise AssertionError(f"no tool message for {call_id}")


def _notes(content: str) -> list[str]:
    return [line for line in content.splitlines() if line.startswith(NOTE)]


def _assert_outside_fence(content: str) -> None:
    lines = content.splitlines()
    fence = next(i for i, line in enumerate(lines) if line.startswith("<<<UNTRUSTED_TOOL_OUTPUT"))
    assert all(i < fence for i, line in enumerate(lines) if line.startswith(NOTE))
    assert lines[0] == "[call_id=f1 status=ok]"


def _assert_persisted_unchanged(result, sink: _Sink, finding: Finding) -> None:
    """The note lives in the conversation only: tool result, event, finding and tier are as
    before (the content the executor returned, the finding the host stored and assessed)."""
    (tool_result,) = [d for d in sink.of(EventType.TOOL_RESULT) if d["call_id"] == "f1"]
    assert tool_result["content"] == _content(finding)
    assert NOTE not in json.dumps([d for _e, d in sink.events], default=str)
    assert result.findings == (finding,)
    (assessment,) = result.assessments
    (event,) = sink.of(EventType.FINDING)
    assert event["finding"] == effective_finding(finding, assessment)


def test_admissible_fail_is_confirmed_in_the_next_request() -> None:
    finding = _finding(QUOTE)
    result, sink, model = _run(finding)

    index, content = _tool_message(model)
    assert index == 2  # the request right after the report call, before the worker ends
    assert _notes(content) == [
        f"{NOTE} finding 1 (report_finding, FAIL) -> admissible now as FAIL "
        f"(llm_assessed, {EVIDENCE_ADMITTED}). Final settlement can keep or lower it, never "
        "raise it."
    ]
    _assert_outside_fence(content)
    assert result.assessments[0].reason_code == EVIDENCE_ADMITTED
    _assert_persisted_unchanged(result, sink, finding)


@pytest.mark.parametrize(
    ("finding", "policy", "code", "hints"),
    [
        pytest.param(
            _finding(EvidenceRef("h1")), GENERAL, WITNESS_NOT_ADMISSIBLE,
            ["evidence #1 (HTTP capture 1) is cited without field or quote; add field "
             "/response/status",
             "HTTP capture n is your n-th successful http_request/http_send call",
             "call report_finding again with the corrected finding"],
            id="witness-not-admissible",
        ),
        pytest.param(
            _finding(EvidenceRef("h1", field="/response/body/text",
                                 quote=f"{MARK} paraphrase")),
            GENERAL, WITNESS_NOT_ADMISSIBLE,
            ["evidence #1 (HTTP capture 1): the quote was not found verbatim in "
             "/response/body/text"],
            id="quote-not-found",
        ),
        pytest.param(
            _finding(), GENERAL, EVIDENCE_NOT_LINKED,
            ["no evidence is cited; PASS/FAIL needs a response witness of this worker",
             "report REVIEW and list what is missing in missing_evidence"],
            id="no-evidence",
        ),
        pytest.param(
            _finding(EvidenceRef(f"ghost-{MARK}", field="/response/body/text",
                                 quote='"card": "4111"')),
            GENERAL, EVIDENCE_NOT_LINKED,
            ["evidence #1 is not a successful, complete call of this worker"],
            id="unlinked-call",
        ),
        pytest.param(
            _finding(QUOTE, missing_evidence=("second account",)), GENERAL,
            MISSING_EVIDENCE_DECLARED,
            ["it claims FAIL but lists missing_evidence"],
            id="missing-evidence-declared",
        ),
        pytest.param(
            _finding(QUOTE, target=f"http://evil.example/{MARK}"), GENERAL, SUBJECT_MISMATCH,
            ["target names another origin than the cited captures"],
            id="subject-mismatch",
        ),
        pytest.param(
            _finding(QUOTE, check="sqli"), ALL_RESERVED, VERIFIER_REQUIRED,
            ["PASS/FAIL of the sqli family is reserved for a deterministic verifier in this run "
             "(blind_sqli_verify, sqli_verify)",
             "otherwise report REVIEW and name the verifier in next_checks"],
            id="verifier-required",
        ),
        pytest.param(
            _finding(QUOTE), STRICT, LLM_VERDICT_NOT_ADMITTED,
            ["Strict Mode admits no model PASS/FAIL"],
            id="strict-mode",
        ),
    ],
)
def test_demoted_fail_names_the_host_code_and_what_is_missing(
    finding, policy, code, hints
) -> None:
    result, sink, model = _run(finding, policy=policy)

    index, content = _tool_message(model)
    assert index == 2
    (note,) = _notes(content)
    assert note.startswith(
        f"{NOTE} finding 1 (report_finding, FAIL) -> would be published as REVIEW ({code}): "
    )
    for hint in hints:
        assert hint in note
    # The note is the host's reading of the very assessment that is published.
    assert result.assessments[0].assurance_tier == "unassessed"
    assert result.assessments[0].reason_code == code
    _assert_outside_fence(content)
    # No model-written call ID, quote, check or target, and no response content.
    for echoed in (MARK, "ghost", SECRET, "4111", "sensitive-data-exposure", TARGET,
                   "evil.example", "h1"):
        assert echoed not in note
    _assert_persisted_unchanged(result, sink, finding)


def test_demoted_pass_gets_the_same_feedback() -> None:
    finding = _finding(EvidenceRef("h1", field="/response/body/text"), verdict=Verdict.PASS)
    _result, _sink, model = _run(finding)

    (note,) = _notes(_tool_message(model)[1])
    # A bare container witnesses only an absence, which never admits a PASS.
    assert note.startswith(
        f"{NOTE} finding 1 (report_finding, PASS) -> would be published as REVIEW "
        f"({ABSENCE_PASS_NOT_ADMISSIBLE}): a PASS needs an affirmative witness"
    )


@pytest.mark.parametrize(
    ("finding", "tool", "policy"),
    [
        pytest.param(_finding(verdict=Verdict.REVIEW), "report_finding", GENERAL, id="review"),
        # A verifier's outcome is not the worker's wording to repair (VERIFIER_OUTCOME_UNATTESTED).
        pytest.param(_finding(QUOTE, check="sqli"), "sqli_verify", ALL_RESERVED, id="verifier"),
        pytest.param(_finding(EvidenceRef("h1")), "report_finding", None, id="legacy-loop"),
    ],
)
def test_no_note_where_there_is_nothing_to_admit(finding, tool, policy) -> None:
    result, _sink, model = _run(finding, tool=tool, policy=policy)

    assert all(
        NOTE not in message.content for messages, _ in model.calls for message in messages
    )
    if tool == "sqli_verify":
        assert result.assessments[0].reason_code == VERIFIER_OUTCOME_UNATTESTED


def test_note_comes_before_the_pre_exit_gate_and_the_gate_still_runs() -> None:
    """The immediate note does not replace ENH-07: a worker that ignores it still gets the one
    repair turn at exit, and the note was already in the request right after the report."""
    result, sink, model = _run(_finding(EvidenceRef("h1")), gate=True)

    index, content = _tool_message(model)
    assert index == 2 and len(_notes(content)) == 1
    assert [d["action"] for d in sink.of(EventType.GUARD)
            if d.get("kind") == "pre_exit_format_gate"] == ["repair_requested",
                                                            "exit_after_repair"]
    assert result.stop_reason is StopReason.COMPLETED


@pytest.mark.parametrize(
    ("target", "code", "hint"),
    [
        pytest.param(f"items-{MARK}", SUBJECT_UNRESOLVED,
                     "target is not an absolute http(s) URL; set target to the URL of the cited "
                     "request", id="subject-unresolved"),
        pytest.param(f"http://evil.example/{MARK}", SUBJECT_MISMATCH,
                     "target names another origin than the cited captures; set target to the URL "
                     "you actually requested", id="subject-mismatch"),
    ],
)
def test_subject_repair_keeps_the_check_and_a_cited_capture_not_the_target(
    target, code, hint
) -> None:
    """A SUBJECT_* defect is the target itself: the note must not also say "same target". Its
    repair rule is the gate's (_GateDefect.repaired_by): same check and a shared HTTP capture."""
    result, _sink, model = _run(_finding(QUOTE, target=target))

    (note,) = _notes(_tool_message(model)[1])
    assert result.assessments[0].reason_code == code
    assert hint in note
    assert (
        "call report_finding again with the corrected finding (same check, the corrected "
        "target, and at least one of the same HTTP captures cited)"
    ) in note
    assert "same target" not in note and "check and target" not in note
    for echoed in (MARK, "evil.example", "items-", TARGET, "h1"):
        assert echoed not in note


def test_non_subject_repair_still_names_the_same_check_and_target() -> None:
    """Paired case: only SUBJECT_* defects drop "same target" from the repair instruction."""
    _result, _sink, model = _run(_finding(EvidenceRef("h1")))

    (note,) = _notes(_tool_message(model)[1])
    assert f"({WITNESS_NOT_ADMISSIBLE})" in note
    assert "call report_finding again with the corrected finding (same check and target)" in note
    assert "corrected target" not in note


@pytest.mark.parametrize("bad_target", [f"items-{MARK}", f"http://evil.example/{MARK}"],
                         ids=["subject-unresolved", "subject-mismatch"])
def test_following_the_subject_note_is_admitted(bad_target) -> None:
    """The repair the note asks for (same check, corrected target, same capture) is admitted."""
    bad = _finding(QUOTE, target=bad_target)
    fixed = _finding(QUOTE)
    model = ScriptedClient([_http(), _report(call_id="f1"), _report(call_id="f2"), _stop(),
                            _stop()])
    loop = AgentLoop(model, _Catalog(), _Executor({"f1": bad, "f2": fixed}), _Sink(), LIMITS,
                     assurance_policy=GENERAL, evidence_lookup=RECORDS.get)
    result = loop.run("task", run_id=WORKER, boundary=BOUNDARY)

    assert [a.reason_code for a in result.assessments][1] == EVIDENCE_ADMITTED
    (note,) = _notes(_tool_message(model, "f2")[1])
    assert note.startswith(f"{NOTE} finding 2 (report_finding, FAIL) -> admissible now as FAIL")
