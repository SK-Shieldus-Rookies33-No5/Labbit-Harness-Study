"""ENH-01: explicit worker retry requests and the bounded retry queue.

Contract owner: `base_harness.retry_requests` (metadata validation, the ledger, the `retry_of`
checks). Its users are covered where they apply the contract: the `report_finding` /
`report_review` tools, `RunConstraints` and both input parsers, the lineage payload
(`lineage_unresolved.retry_requests`), the planner's decision validation and the engine gate.

What a failure means for a user: a worker's retry request is lost or mislabelled, the planner
is shown a request it may no longer answer, a retry runs past its cap or without changing what
stopped the first attempt, or a run that never uses the feature changes its serialized bytes.

Expected values are written here from the ENH-01 brief (reasons, caps 1 and 3, the precondition
each reason names) and from the inputs of each test; none is read back from the code under test.
Scripted models and a scripted worker only: nothing here is provider verification.
"""

from __future__ import annotations

import json
from dataclasses import asdict, fields, replace
from pathlib import Path
from typing import Any

import lineage_fakes as fx
import pytest
from jsonschema import Draft202012Validator
from test_app import TARGET as APP_TARGET
from test_app import _calls, _events, _harness, _text
from test_intent_lineage_integration import (
    SCHEDULED,
    SKIPPED,
    TARGET,
    Outcome,
    ScriptWorker,
    _engine_run,
    _intent,
)

from base_harness import retry_requests as rr
from base_harness.config import LoopLimits
from base_harness.intent_context import LineageContractError
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError, iterative, lineage_payload
from base_harness.planner.iterative import (
    decision_schema,
    decision_to_json,
    validate_decision_payload,
)
from base_harness.report.json_reporter import public_finding
from base_harness.retry_requests import (
    RETRY_REASONS,
    RetryRejection,
    RetryState,
    build_retry_ledger,
    check_retries,
    retry_request_rows,
    without_rejected_retries,
)
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.server import api
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.common.findings import report_finding_tool, report_review_tool
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    Finding,
    IntentExecutionSummary,
    IntentTask,
    PlannerAction,
    PlannerDecision,
    RetryRequestFinding,
    RunConstraints,
    StopReason,
    SupersessionLink,
    ToolCall,
    ToolContext,
    ToolSpec,
    Verdict,
    to_jsonable,
)
from base_harness.worker_profiles import load_snapshot

CONTEXT = ToolContext("run", "call", frozenset(), timeout_s=1.5)
URL = "https://bank.example/api/notices/search"
REVIEW_ARGS = {
    "check": "sqli", "title": "baseline not reached", "target": URL,
    "rationale": "tool calls ran out before the baseline", "reason_code": "BUDGET",
    "missing_evidence": ["baseline response"],
}
RETRY_KEYS = ("retry_requested", "retry_reason", "retry_hint")
# The finding object of report-v2 (schemas/report-v2.schema.json, additionalProperties false).
REPORT_V2_FINDING_KEYS = {
    "check", "verdict", "title", "target", "rationale", "evidence", "remediation",
    "reason_code", "missing_evidence", "limitations", "next_checks", "collection",
    "confirmed_impact", "potential_impact",
}


def _asking(finding: Finding, reason: str | None, hint: dict[str, Any] | None = None,
            **overrides: Any) -> RetryRequestFinding:
    """`finding` as a retry request (what report_review builds when a worker asks)."""
    values = {item.name: getattr(finding, item.name) for item in fields(Finding)}
    values.update(retry_requested=True, retry_reason=reason, retry_hint=hint)
    values.update(overrides)
    return RetryRequestFinding(**values)


# =========================================================================== worker metadata


def test_the_reasons_are_the_four_of_the_brief():
    assert RETRY_REASONS == (
        "budget_exhausted", "wrong_profile", "auth_expired", "precondition_missing")


def test_report_review_records_a_valid_retry_request_with_a_normalized_hint():
    output = report_review_tool().handler({
        **REVIEW_ARGS, "retry_requested": True, "retry_reason": "budget_exhausted",
        "retry_hint": {"min_steps": 12, "min_tool_calls": 40, "recommended_profile": "sqli_proof"},
    }, CONTEXT)
    assert not output.is_error
    finding = output.findings[0]
    assert type(finding) is RetryRequestFinding
    assert (finding.verdict, finding.retry_requested, finding.retry_reason) == (
        Verdict.REVIEW, True, "budget_exhausted")
    # The fixed key order, whatever order the worker wrote.
    assert list(finding.retry_hint.items()) == [
        ("recommended_profile", "sqli_proof"), ("min_tool_calls", 40), ("min_steps", 12)]
    assert "Retry requested (budget_exhausted)" in output.content
    serialized = to_jsonable(finding)
    assert serialized["retry_requested"] is True
    assert serialized["retry_reason"] == "budget_exhausted"
    # report-v2 forbids additional finding properties: the public finding never carries them.
    assert not set(RETRY_KEYS) & set(public_finding(finding))


@pytest.mark.parametrize("tool", [report_review_tool, report_finding_tool])
def test_a_report_without_retry_fields_is_unchanged(tool):
    args = dict(REVIEW_ARGS) if tool is report_review_tool else {**REVIEW_ARGS, "verdict": "REVIEW"}
    output = tool().handler(args, CONTEXT)
    assert not output.is_error
    finding = output.findings[0]
    # The plain type with the report-v2 field set: verifier tools and the loop compare
    # dataclasses.asdict(finding) byte for byte, so no finding may gain a field by default.
    assert type(finding) is Finding
    assert set(asdict(finding)) == set(to_jsonable(finding)) == REPORT_V2_FINDING_KEYS
    assert "Retry requested" not in output.content


def test_finding_keeps_the_report_v2_field_set():
    assert {item.name for item in fields(Finding)} == REPORT_V2_FINDING_KEYS
    assert {item.name for item in fields(RetryRequestFinding)} == (
        REPORT_V2_FINDING_KEYS | set(RETRY_KEYS))


@pytest.mark.parametrize(("extra", "message"), [
    ({"retry_requested": True}, "needs retry_reason"),
    ({"retry_requested": True, "retry_reason": "try_again"}, "needs retry_reason"),
    ({"retry_requested": True, "retry_reason": None}, "needs retry_reason"),
    ({"retry_requested": "yes", "retry_reason": "auth_expired"}, "must be true or false"),
    ({"retry_reason": "auth_expired"}, "need retry_requested=true"),
    ({"retry_requested": False, "retry_hint": {"min_steps": 3}}, "need retry_requested=true"),
    ({"retry_requested": True, "retry_reason": "auth_expired", "retry_hint": ["x"]},
     "must be an object"),
    ({"retry_requested": True, "retry_reason": "auth_expired",
      "retry_hint": {"password": "hunter2"}}, "accepts only"),
    ({"retry_requested": True, "retry_reason": "budget_exhausted",
      "retry_hint": {"min_tool_calls": 0}}, "min_tool_calls must be an integer in 1..1000"),
    ({"retry_requested": True, "retry_reason": "budget_exhausted",
      "retry_hint": {"min_tool_calls": 1001}}, "min_tool_calls must be an integer in 1..1000"),
    ({"retry_requested": True, "retry_reason": "budget_exhausted",
      "retry_hint": {"min_steps": True}}, "min_steps must be an integer in 1..200"),
    ({"retry_requested": True, "retry_reason": "budget_exhausted",
      "retry_hint": {"min_steps": 201}}, "min_steps must be an integer in 1..200"),
    ({"retry_requested": True, "retry_reason": "wrong_profile",
      "retry_hint": {"recommended_profile": "sqli proof"}}, "must be a worker profile ID"),
    ({"retry_requested": True, "retry_reason": "precondition_missing",
      "retry_hint": {"precondition": "Authorization: Bearer abc.def"}}, "short identifier"),
    ({"retry_requested": True, "retry_reason": "precondition_missing",
      "retry_hint": {"precondition": "x" * 65}}, "short identifier"),
], ids=lambda value: value if isinstance(value, str) else None)
def test_invalid_retry_metadata_is_refused_and_records_nothing(extra, message):
    output = report_review_tool().handler({**REVIEW_ARGS, **extra}, CONTEXT)
    assert output.is_error and output.findings == ()
    assert message in output.content
    # The refusal never echoes a hint value.
    assert "hunter2" not in output.content and "Bearer" not in output.content


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_only_a_review_can_ask_for_a_retry(verdict):
    args = {**REVIEW_ARGS, "verdict": verdict, "retry_requested": True,
            "retry_reason": "budget_exhausted"}
    output = report_finding_tool().handler(args, CONTEXT)
    assert output.is_error and output.findings == ()
    allowed = report_finding_tool().handler({**args, "verdict": "REVIEW"}, CONTEXT)
    assert not allowed.is_error and type(allowed.findings[0]) is RetryRequestFinding


@pytest.mark.parametrize("tool", [report_review_tool, report_finding_tool])
def test_the_tool_schema_offers_optional_bounded_retry_fields(tool):
    parameters = tool().parameters
    Draft202012Validator.check_schema(parameters)
    properties = parameters["properties"]
    assert properties["retry_requested"]["default"] is False
    assert properties["retry_reason"]["enum"] == list(RETRY_REASONS)
    assert properties["retry_hint"]["additionalProperties"] is False
    assert set(properties["retry_hint"]["properties"]) == {
        "recommended_profile", "min_tool_calls", "min_steps", "precondition"}
    assert not set(RETRY_KEYS) & set(parameters["required"])


# =========================================================================== ledger helpers


def _task(identifier: str, **fields: Any) -> IntentTask:
    values: dict[str, Any] = dict(
        id=identifier, intent="check search", task="check search", instructions="do it",
        tools=(), max_steps=8, max_tool_calls=16, target=URL, profile_id="general",
    )
    values.update(fields)
    return IntentTask(**values)


def _finding(verdict: Verdict = Verdict.REVIEW, reason: str | None = None, *,
             hint: dict[str, Any] | None = None, target: str = URL, check: str = "sqli") -> Finding:
    plain = Finding(check=check, verdict=verdict, title="t", target=target, rationale="r")
    return plain if reason is None else _asking(plain, reason, hint)


def _summary(identifier: str, round_index: int, *findings: Finding) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        intent_id=identifier, worker_run_id=f"w-{identifier}", round_index=round_index,
        intent="check search", target=URL, stop_reason=StopReason.COMPLETED, final_text="done",
        steps=1, tool_calls=0, findings=findings,
    )


def _decision(round_index: int, *tasks: IntentTask) -> PlannerDecision:
    return PlannerDecision(
        round_index=round_index, action=PlannerAction.CONTINUE, summary="s", intents=tasks)


def _ledger(decisions, summaries, *, per_reason: int = 1, per_target: int = 3):
    return build_retry_ledger(
        decisions, summaries, max_per_reason=per_reason, max_per_target=per_target)


A = _task("a1")
A_ASKS_BUDGET = _summary("a1", 1, _finding(reason="budget_exhausted", hint={"min_tool_calls": 40}))


# =========================================================================== ledger


def test_an_open_request_is_projected_with_its_remaining_budget():
    ledger = _ledger([_decision(1, A)], [A_ASKS_BUDGET])
    assert [item.state for item in ledger.entries] == [RetryState.ACTIVE]
    assert retry_request_rows(ledger) == [{
        "source_intent_id": "a1", "check": "sqli", "retry_reason": "budget_exhausted",
        "retry_hint": {"min_tool_calls": 40}, "retries_left": {"reason": 1, "target": 3},
    }]


def test_a_run_without_requests_has_an_empty_ledger():
    ledger = _ledger([_decision(1, A)], [_summary("a1", 1, _finding())])
    assert ledger.entries == () and retry_request_rows(ledger) == []


@pytest.mark.parametrize("finding", [
    replace(_finding(reason="budget_exhausted"), retry_reason="try_again"),
    replace(_finding(reason="budget_exhausted"), verdict=Verdict.FAIL),
    replace(_finding(reason="budget_exhausted"), retry_requested="yes"),
    replace(_finding(reason="budget_exhausted"), retry_requested=False),
    replace(_finding(reason="budget_exhausted"), retry_hint={"password": "hunter2"}),
])
def test_metadata_that_does_not_validate_is_not_a_request(finding):
    assert _ledger([_decision(1, A)], [_summary("a1", 1, finding)]).entries == ()


def test_a_free_text_check_is_projected_as_other():
    summary = _summary("a1", 1, _finding(reason="auth_expired", check="SQL Injection (q)"))
    assert retry_request_rows(_ledger([_decision(1, A)], [summary]))[0]["check"] == "other"


def test_a_retry_that_ran_clears_the_request():
    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    ledger = _ledger(
        [_decision(1, A), _decision(2, retry)],
        [A_ASKS_BUDGET, _summary("a2", 2, _finding(Verdict.PASS))],
    )
    assert [(e.request.source_intent_id, e.state, e.retried_by) for e in ledger.entries] == [
        ("a1", RetryState.RETRIED, "a2")]
    assert retry_request_rows(ledger) == []


def test_a_retry_that_never_ran_spends_nothing():
    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    ledger = _ledger([_decision(1, A), _decision(2, retry)], [A_ASKS_BUDGET])   # a2 was skipped
    assert retry_request_rows(ledger)[0]["retries_left"] == {"reason": 1, "target": 3}


def test_a_decided_outcome_from_another_intent_resolves_the_request():
    other = _task("b1", profile_id="sqli_proof")    # other work: not a repeat of a1
    ledger = _ledger(
        [_decision(1, A), _decision(2, other)],
        [A_ASKS_BUDGET, _summary("b1", 2, _finding(Verdict.FAIL))],
    )
    assert ledger.entries[0].state is RetryState.RESOLVED and retry_request_rows(ledger) == []
    late = _task("a2", retry_of="a1", max_tool_calls=40)
    assert check_retries([late], ledger) == ((0, RetryRejection.NOT_ACTIVE),)
    # A decided outcome for another check on the same target resolves nothing.
    unrelated = _ledger(
        [_decision(1, A), _decision(2, other)],
        [A_ASKS_BUDGET, _summary("b1", 2, _finding(Verdict.FAIL, check="xss"))],
    )
    assert unrelated.entries[0].state is RetryState.ACTIVE


def test_the_same_reason_is_retried_at_most_once_per_target_and_check():
    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    decisions = [_decision(1, A), _decision(2, retry)]
    again = _summary("a2", 2, _finding(reason="budget_exhausted"))
    ledger = _ledger(decisions, [A_ASKS_BUDGET, again])
    assert [(e.request.source_intent_id, e.state) for e in ledger.entries] == [
        ("a1", RetryState.RETRIED), ("a2", RetryState.CAP_EXHAUSTED)]
    # Terminal REVIEW: gone from the planner's list, and a third attempt is refused.
    assert retry_request_rows(ledger) == []
    third = _task("a3", retry_of="a2", max_tool_calls=60)
    assert check_retries([third], ledger) == ((0, RetryRejection.CAP_EXHAUSTED),)
    # The paired allow case: a cap of 2 keeps the second request open and admits the retry.
    wider = _ledger(decisions, [A_ASKS_BUDGET, again], per_reason=2)
    assert retry_request_rows(wider)[0]["retries_left"] == {"reason": 1, "target": 2}
    assert check_retries([third], wider) == ()


def test_the_cap_follows_the_key_not_the_intent():
    """A second, independent intent on the same target and check shares the reason budget."""
    twin = _task("b1")
    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    ledger = _ledger(
        [_decision(1, A, twin), _decision(2, retry)],
        [A_ASKS_BUDGET, _summary("b1", 1, _finding(reason="budget_exhausted")),
         _summary("a2", 2, _finding())],
    )
    assert [(e.request.source_intent_id, e.state) for e in ledger.entries] == [
        ("a1", RetryState.RETRIED), ("b1", RetryState.CAP_EXHAUSTED)]


def test_chained_distinct_reasons_run_until_the_target_cap_of_three():
    a = _task("a1", profile_id="general")
    b = _task("b1", retry_of="a1", profile_id="sqli_proof")                    # wrong_profile
    c = _task("c1", retry_of="b1", profile_id="sqli_proof", max_tool_calls=24)  # budget
    d = _task("d1", retry_of="c1", profile_id="sqli_proof", max_tool_calls=24,
              depends_on=("login1",))                                          # auth
    e = _task("e1", retry_of="d1", profile_id="sqli_proof", max_tool_calls=24,
              prior_intent_refs=("seed1",))                                    # precondition
    # Each worker words the target differently: the chain still counts against one key.
    asks = [
        _summary("a1", 1, _finding(reason="wrong_profile")),
        _summary("b1", 2, _finding(reason="budget_exhausted", target=URL + "?q=1")),
        _summary("c1", 3, _finding(reason="auth_expired", target=URL + "/")),
        _summary("d1", 4, _finding(reason="precondition_missing", target="search route")),
    ]
    steps = [(a, None), (b, {"reason": 1, "target": 3}), (c, {"reason": 1, "target": 2}),
             (d, {"reason": 1, "target": 1})]
    decisions: list[PlannerDecision] = []
    for index, (task, left) in enumerate(steps):
        ledger = _ledger(decisions, asks[:index])
        if left is not None:
            rows = retry_request_rows(ledger)
            assert [(row["source_intent_id"], row["retries_left"]) for row in rows] == [
                (task.retry_of, left)]
            assert check_retries([task], ledger) == ()
        decisions.append(_decision(index + 1, task))
    spent = _ledger(decisions, asks)
    assert [e.state for e in spent.entries] == [
        RetryState.RETRIED, RetryState.RETRIED, RetryState.RETRIED, RetryState.CAP_EXHAUSTED]
    assert retry_request_rows(spent) == []
    assert check_retries([e], spent) == ((0, RetryRejection.CAP_EXHAUSTED),)
    # The paired allow case: a target cap of 4 admits the fourth retry.
    wider = _ledger(decisions, asks, per_target=4)
    assert retry_request_rows(wider)[0]["retries_left"] == {"reason": 1, "target": 1}
    assert check_retries([e], wider) == ()


@pytest.mark.parametrize(("per_reason", "per_target"), [(0, 3), (1, 0)])
def test_a_zero_cap_makes_every_request_terminal(per_reason, per_target):
    ledger = _ledger(
        [_decision(1, A)], [A_ASKS_BUDGET], per_reason=per_reason, per_target=per_target)
    assert ledger.entries[0].state is RetryState.CAP_EXHAUSTED
    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    assert check_retries([retry], ledger) == ((0, RetryRejection.CAP_EXHAUSTED),)


# =========================================================================== retry_of checks


def _asks(reason: str, source: IntentTask = A):
    return _ledger([_decision(1, source)], [_summary(source.id, 1, _finding(reason=reason))])


@pytest.mark.parametrize(("changes", "accepted"), [
    ({}, False),
    ({"max_tool_calls": 16, "max_steps": 8}, False),
    ({"max_tool_calls": 12, "max_steps": 6}, False),
    ({"profile_id": "sqli_proof"}, False),            # not what budget_exhausted names
    ({"max_tool_calls": 17}, True),
    ({"max_steps": 9}, True),
])
def test_a_budget_retry_needs_a_larger_budget(changes, accepted):
    retry = _task("a2", retry_of="a1", **changes)
    expected = () if accepted else ((0, RetryRejection.UNCHANGED),)
    assert check_retries([retry], _asks("budget_exhausted")) == expected


@pytest.mark.parametrize(("changes", "accepted"), [
    ({}, False),
    ({"max_tool_calls": 30}, False),
    ({"profile_id": "sqli_proof"}, True),
])
def test_a_profile_retry_needs_a_different_profile(changes, accepted):
    retry = _task("a2", retry_of="a1", **changes)
    expected = () if accepted else ((0, RetryRejection.UNCHANGED),)
    assert check_retries([retry], _asks("wrong_profile")) == expected


@pytest.mark.parametrize("reason", ["auth_expired", "precondition_missing"])
@pytest.mark.parametrize(("changes", "accepted"), [
    ({}, False),
    ({"max_tool_calls": 30}, False),
    ({"prior_intent_refs": ("a1",)}, False),          # citing what failed changes nothing
    ({"prior_intent_refs": ("a1", "login1")}, True),
    ({"depends_on": ("login2",)}, True),
    ({"discovery_ids": ("disc_1",)}, True),
])
def test_a_session_or_precondition_retry_needs_a_new_input(reason, changes, accepted):
    retry = _task("a2", retry_of="a1", **changes)
    expected = () if accepted else ((0, RetryRejection.UNCHANGED),)
    assert check_retries([retry], _asks(reason)) == expected


def test_a_retry_keeps_the_target_of_its_source():
    moved = _task("a2", retry_of="a1", max_tool_calls=40, target=URL + "/other")
    assert check_retries([moved], _asks("budget_exhausted")) == (
        (0, RetryRejection.TARGET_CHANGED),)


def test_retry_of_names_an_executed_intent_with_an_open_request():
    ledger = _ledger(
        [_decision(1, A, _task("quiet1"), _task("skipped1"))],
        [A_ASKS_BUDGET, _summary("quiet1", 1, _finding())],
    )
    batch = [
        _task("n1", retry_of="ghost", max_tool_calls=40),      # never proposed
        _task("n2", retry_of="skipped1", max_tool_calls=40),   # proposed, never ran
        _task("n3", retry_of="n3", max_tool_calls=40),         # itself
        _task("n4", retry_of="quiet1", max_tool_calls=40),     # ran, asked for nothing
        _task("n5", retry_of="a1", max_tool_calls=40),         # valid
        _task("n6", retry_of="a1", max_tool_calls=41),         # the same request twice
        _task("n7", target=URL + "/other"),                    # no retry_of, other work
    ]
    assert check_retries(batch, ledger) == (
        (0, RetryRejection.SOURCE_UNKNOWN), (1, RetryRejection.SOURCE_UNKNOWN),
        (2, RetryRejection.SOURCE_UNKNOWN), (3, RetryRejection.NOT_REQUESTED),
        (5, RetryRejection.DUPLICATE),
    )


def test_one_batch_cannot_exceed_the_target_cap():
    twin = _task("b1")
    ledger = _ledger(
        [_decision(1, A, twin)],
        [_summary("a1", 1, _finding(reason="budget_exhausted")),
         _summary("b1", 1, _finding(reason="wrong_profile"))],
        per_target=1,
    )
    batch = [_task("a2", retry_of="a1", max_tool_calls=40),
             _task("b2", retry_of="b1", profile_id="sqli_proof")]
    assert check_retries(batch, ledger) == ((1, RetryRejection.CAP_EXHAUSTED),)


def test_the_engine_gate_drops_refused_retries_and_their_own_permission_requests():
    ledger = _asks("budget_exhausted")
    unchanged = _task("a2", retry_of="a1")
    other = _task("c1")
    requests = ({"tool": "http_request", "url": "u0"}, {"tool": "http_request", "url": "u1"},
                {"tool": "http_request", "url": "u2"})
    decision = replace(
        _decision(2, unchanged, other), permission_requests=requests,
        permission_intents={0: ("a2",), 1: ("a2", "c1"), 2: ("c1",)},
    )
    other = replace(other, target=URL + "/other")
    decision = replace(decision, intents=(unchanged, other))
    result = without_rejected_retries(decision, ledger)
    kept, refused = result.decision, result.refused
    assert refused == (("a2", RetryRejection.UNCHANGED),)
    assert [task.id for task in kept.intents] == ["c1"]
    assert kept.permission_requests == requests[1:]
    assert dict(kept.permission_intents) == {0: ("c1",), 1: ("c1",)}
    # Each kept request names its position in the decision as received.
    assert result.kept_requests == (1, 2)
    # The paired allow case: a changed retry leaves the decision untouched.
    changed = replace(decision, intents=(replace(unchanged, max_tool_calls=40), other))
    assert without_rejected_retries(changed, ledger) == rr.RetryFilter(changed, (), (0, 1, 2))


# =========================================================================== constraints


def test_the_caps_default_to_one_and_three_and_stay_out_of_serialized_bytes():
    constraints = RunConstraints()
    assert (constraints.max_retries_per_reason, constraints.max_retries_per_target) == (1, 3)
    assert not {"max_retries_per_reason", "max_retries_per_target"} & set(
        to_jsonable(constraints))
    assert to_jsonable(RunConstraints(max_retries_per_target=5))["max_retries_per_target"] == 5
    assert "retry_of" not in to_jsonable(_task("a1"))
    assert to_jsonable(_task("a2", retry_of="a1"))["retry_of"] == "a1"


@pytest.mark.parametrize("key", ["max_retries_per_reason", "max_retries_per_target"])
@pytest.mark.parametrize("value", [-1, 11, True, 1.0, "1", None])
def test_a_cap_outside_zero_to_ten_is_refused_everywhere(key, value, tmp_path):
    with pytest.raises(ValueError, match=f"{key} must be an integer in 0..10"):
        RunConstraints(**{key: value})
    with pytest.raises(api._HttpApiError) as caught:
        api._parse_constraints({key: value})
    assert (caught.value.status, caught.value.code) == (400, "invalid_constraints")
    with pytest.raises(ExperimentError):
        load_experiment(_plan(tmp_path, {key: value}))


def test_both_parsers_accept_the_caps_and_the_plan_round_trips(tmp_path):
    parsed = api._parse_constraints({"max_retries_per_reason": 0, "max_retries_per_target": 10})
    assert (parsed.max_retries_per_reason, parsed.max_retries_per_target) == (0, 10)
    assert api._parse_constraints({}) == RunConstraints()
    default = load_experiment(_plan(tmp_path, {}))
    assert (default.constraints.max_retries_per_reason,
            default.constraints.max_retries_per_target) == (1, 3)
    assert not {"max_retries_per_reason", "max_retries_per_target"} & set(
        default.to_dict()["budgets"])
    tuned = load_experiment(_plan(tmp_path, {"max_retries_per_reason": 2,
                                             "max_retries_per_target": 4}))
    document = tuned.to_dict()
    assert (document["budgets"]["max_retries_per_reason"],
            document["budgets"]["max_retries_per_target"]) == (2, 4)
    path = tmp_path / "export.json"
    path.write_text(json.dumps(document))
    assert load_experiment(path).to_dict() == document


def _plan(tmp_path: Path, budgets: dict[str, Any]) -> Path:
    path = tmp_path / "plan.json"
    path.write_text(json.dumps({
        "schema_version": "experiment-1", "name": "retry", "objective": "Audit {base_url}/",
        "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
        "budgets": {"max_rounds": 3, **budgets},
        "provider_file": "prov/p.json", "output": {"dir": "out"},
    }))
    return path


# =========================================================================== lineage payload

LEGACY_UNRESOLVED_KEYS = [
    "incomplete_intent_count", "open_required_work", "open_required_work_total",
    "open_required_work_omitted",
]
R5_ASKS = replace(fx.R5_SUMMARY, findings=(
    _asking(fx.R5_FINDING, "precondition_missing", {"precondition": "seed-account"}),
))


def _round6_ledger(summary: IntentExecutionSummary = R5_ASKS, **caps: int):
    state = replace(fx.state_round6(), summaries=(fx.R3_SUMMARY, summary))
    return _ledger(state.decisions, state.summaries, **caps), state


def _unresolved(ledger, **issue: Any) -> dict[str, Any]:
    round_input, *_ = fx.issue(fx.round6_records(), for_round=6, **issue)
    segment = lineage_payload.decide_segment(
        round_input, {}, guidance="g", **({} if ledger is None else {"retry_requests": ledger}))
    return segment["lineage_unresolved"]


def test_a_run_without_requests_keeps_the_four_unresolved_keys():
    assert list(_unresolved(None)) == LEGACY_UNRESOLVED_KEYS
    quiet, _ = _round6_ledger(fx.R5_SUMMARY)
    assert quiet.entries == ()
    assert _unresolved(quiet) == _unresolved(None)


def test_active_requests_are_projected_into_lineage_unresolved():
    ledger, _ = _round6_ledger()
    unresolved = _unresolved(ledger)
    assert list(unresolved) == [
        *LEGACY_UNRESOLVED_KEYS, "retry_requests", "retry_requests_total",
        "retry_requests_omitted"]
    assert unresolved["retry_requests"] == [{
        "source_intent_id": "r5_params_notices", "check": "sqli",
        "retry_reason": "precondition_missing", "retry_hint": {"precondition": "seed-account"},
        "retries_left": {"reason": 1, "target": 3},
    }]
    assert (unresolved["retry_requests_total"], unresolved["retry_requests_omitted"]) == (1, 0)
    # The four earlier keys keep their values.
    assert {k: unresolved[k] for k in LEGACY_UNRESOLVED_KEYS} == _unresolved(None)


def test_a_spent_cap_leaves_the_list_empty_but_present():
    ledger, _ = _round6_ledger(per_target=0)
    unresolved = _unresolved(ledger)
    assert (unresolved["retry_requests"], unresolved["retry_requests_total"],
            unresolved["retry_requests_omitted"]) == ([], 0, 0)


def test_a_request_with_an_excluded_value_or_an_unknown_source_is_omitted_and_counted():
    ledger, _ = _round6_ledger()
    host = fx.FakeLineageHost()
    host.add_secret("seed-account")
    hidden = _unresolved(ledger, host=host)
    assert (hidden["retry_requests"], hidden["retry_requests_total"],
            hidden["retry_requests_omitted"]) == ([], 1, 1)
    assert "seed-account" not in json.dumps(hidden)
    # A source that is not a record of this snapshot is not shown either.
    stranger = _ledger([_decision(1, A)], [A_ASKS_BUDGET])
    foreign = _unresolved(stranger)
    assert (foreign["retry_requests"], foreign["retry_requests_omitted"]) == ([], 1)


def test_the_builder_refuses_anything_but_a_ledger():
    with pytest.raises(LineageContractError):
        _unresolved([{"source_intent_id": "r5_params_notices"}])


# =========================================================================== planner validation

LINEAGE = CONTEXT_MODE_INTENT_LINEAGE
LSPEC = replace(fx.SPEC, constraints=replace(fx.SPEC.constraints, context_mode=LINEAGE))
SOURCE_TARGET = fx.R5_PARAMS.target


def _catalog_planner() -> Planner:
    registry = ToolRegistry()
    registry.register_all([
        ToolSpec(name, name, {"type": "object"}, lambda args, ctx: "ok")
        for name in ("read", "http_request")
    ])
    return Planner(ScriptedClient([]), registry, snapshot=load_snapshot())


def _validate(intents: list[dict[str, Any]], *, spec=LSPEC, state=None, lineage: bool = True,
              host: Any = None):
    planner = _catalog_planner()
    _, default_state = _round6_ledger()
    pair: dict[str, Any] = {}
    if lineage:
        round_input, handoff, *_ = fx.issue(fx.round6_records(), for_round=6, host=host)
        pair = {"intent_context": round_input, "lineage_handoff": handoff}
    content = json.dumps({"action": "continue", "summary": "next", "intents": intents})
    return validate_decision_payload(
        spec, content, state if state is not None else default_state, planner.catalog,
        LoopLimits(), remaining_intents=None, remaining_steps=None, remaining_tool_calls=None,
        round_index=6, planner_steps=0, planner_tool_calls=0, error_cls=PlannerError,
        snapshot=planner.snapshot, **pair,
    )


def _retry_intent(**changes: Any) -> dict[str, Any]:
    item = {
        "id": "r6_retry", "profile_id": "general", "intent": "Retry the search check",
        "task": "Retry the search check", "instructions": "Use the seeded account",
        "max_steps": 8, "max_tool_calls": 16, "target": SOURCE_TARGET,
        "retry_of": "r5_params_notices", "prior_intent_refs": ["r3_recon_notices"],
    }
    item.update(changes)
    return {key: value for key, value in item.items() if value is not None}


def test_the_lineage_schema_gains_retry_of_and_the_legacy_schema_does_not():
    planner = _catalog_planner()
    limits = LoopLimits()
    lineage_item = decision_schema(
        planner.catalog, limits, None, planner.snapshot, context_mode=LINEAGE, card_overrides={},
    )["properties"]["intents"]["items"]["properties"]
    legacy_item = decision_schema(
        planner.catalog, limits, None, planner.snapshot,
    )["properties"]["intents"]["items"]["properties"]
    assert lineage_item["retry_of"] == {"type": "string", "pattern": iterative._ID_PATTERN}
    assert "retry_of" not in legacy_item
    assert set(lineage_item) - set(legacy_item) == {"prior_intent_refs", "retry_of"}


def test_a_changed_retry_validates_and_keeps_retry_of_through_serialization():
    decision = _validate([_retry_intent()])     # precondition_missing: a new prior_intent_ref
    task = decision.intents[0]
    assert (task.retry_of, task.prior_intent_refs) == ("r5_params_notices", ("r3_recon_notices",))
    assert json.loads(decision_to_json(decision))["intents"][0]["retry_of"] == "r5_params_notices"
    plain = _validate([_retry_intent(
        retry_of=None, prior_intent_refs=None, target="https://bank.example/elsewhere")])
    assert plain.intents[0].retry_of is None
    assert "retry_of" not in json.loads(decision_to_json(plain))["intents"][0]


@pytest.mark.parametrize(("changes", "code"), [
    ({"prior_intent_refs": None}, "retry_unchanged"),
    ({"prior_intent_refs": None, "max_tool_calls": 30}, "retry_unchanged"),
    ({"target": "https://bank.example/elsewhere"}, "retry_target_changed"),
    ({"retry_of": "r3_recon_notices", "prior_intent_refs": None}, "retry_not_requested"),
    ({"retry_of": "r5_export"}, "retry_source_unknown"),
    ({"retry_of": "never_seen"}, "retry_source_unknown"),
])
def test_a_refused_retry_is_reported_by_position_and_code_only(changes, code):
    with pytest.raises(PlannerError) as caught:
        _validate([_retry_intent(**changes)])
    message = str(caught.value)
    assert message.startswith(f"retry_of rejected for intents[0]: {code}. ")
    assert rr.RETRY_REJECTION_HINTS[RetryRejection(code)] in message
    # Host text never echoes a model-supplied ID.
    assert "r6_retry" not in message and "never_seen" not in message


def test_a_spent_cap_refuses_the_retry_at_validation():
    spec = replace(LSPEC, constraints=replace(LSPEC.constraints, max_retries_per_reason=0))
    with pytest.raises(PlannerError) as caught:
        _validate([_retry_intent()], spec=spec)
    assert str(caught.value).startswith("retry_of rejected for intents[0]: retry_cap_exhausted. ")


def test_a_malformed_retry_of_is_a_schema_error_named_by_path_only():
    with pytest.raises(PlannerError) as caught:
        _validate([_retry_intent(retry_of="bad id with SENTINEL")])
    assert str(caught.value) == "invalid decision at intents.0.retry_of: pattern"


def test_legacy_mode_refuses_retry_of_in_the_schema():
    with pytest.raises(PlannerError, match="retry_of"):
        _validate(
            [_retry_intent(prior_intent_refs=None)], spec=fx.SPEC, state=fx.state_round6(),
            lineage=False,
        )


# =========================================================================== engine

ASK = _asking(
    Finding(
        check="sqli", verdict=Verdict.REVIEW, title="baseline not reached",
        target=TARGET + "/api/x", rationale="ran out of tool calls", reason_code="BUDGET",
    ),
    "budget_exhausted", {"min_tool_calls": 4},
)
DECIDED = Finding(
    check="sqli", verdict=Verdict.PASS, title="no injection", target=TARGET + "/api/x",
    rationale="verified",
)
NO_FLOOR = {"min_intent_steps": 0, "min_intent_tool_calls": 0}


def _retry_rounds(**retry: Any) -> dict[int, list[dict[str, Any]]]:
    return {
        1: [_intent("a1", target=TARGET + "/api/x")],
        2: [_intent("a2", target=TARGET + "/api/x", retry_of="a1", **retry)],
        3: [_intent("z3")],
    }


def test_engine_run_shows_the_request_admits_the_changed_retry_and_clears_it():
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,)), "a2": Outcome(findings=(DECIDED,))})
    run = _engine_run(_retry_rounds(max_tool_calls=4), worker, **NO_FLOOR)
    assert worker.started == ["a1", "a2", "z3"]
    # Round 1: no worker has asked yet, so the payload keeps its earlier shape.
    assert list(run.payload(1)["lineage_unresolved"]) == LEGACY_UNRESOLVED_KEYS
    unresolved = run.payload(2)["lineage_unresolved"]
    assert unresolved["retry_requests"] == [{
        "source_intent_id": "a1", "check": "sqli", "retry_reason": "budget_exhausted",
        "retry_hint": {"min_tool_calls": 4}, "retries_left": {"reason": 1, "target": 3},
    }]
    assert (unresolved["retry_requests_total"], unresolved["retry_requests_omitted"]) == (1, 0)
    # Round 3: the retry ran, so the request is gone.
    cleared = run.payload(3)["lineage_unresolved"]
    assert (cleared["retry_requests"], cleared["retry_requests_total"]) == ([], 0)
    scheduled = {event.intent_id: event.data for event in run.events_of(SCHEDULED)}
    assert scheduled["a2"]["retry_of"] == "a1"
    assert "retry_of" not in scheduled["a1"] and "retry_of" not in scheduled["z3"]
    tasks = {task.id: task for decision in run.result.state.decisions for task in decision.intents}
    assert (tasks["a2"].retry_of, tasks["a1"].retry_of) == ("a1", None)


def test_engine_gate_skips_an_unchanged_retry_whatever_the_planner_validated(monkeypatch):
    # A planner that does not apply the retry rules (any custom `protocols.Planner`).
    monkeypatch.setattr(iterative, "check_retries", lambda *args, **kwargs: ())
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
    run = _engine_run(_retry_rounds(), worker, **NO_FLOOR)      # the same 3 steps / 2 calls
    assert worker.started == ["a1", "z3"]
    assert [(event.intent_id, event.data["reason"]) for event in run.events_of(SKIPPED)] == [
        ("a2", "input_unavailable")]
    assert [(work.intent_id, work.reason, work.detail)
            for work in run.result.state.incomplete_work if work.intent_id == "a2"] == [
        ("a2", "input_unavailable", "retry_of:retry_unchanged")]
    assert run.result.stop_reason.value != "planner_error"
    # The skipped retry spent nothing: the request is still offered in round 3.
    assert [row["source_intent_id"]
            for row in run.payload(3)["lineage_unresolved"]["retry_requests"]] == ["a1"]


def test_two_rounds_of_only_refused_retries_end_the_run_as_incomplete(monkeypatch):
    monkeypatch.setattr(iterative, "check_retries", lambda *args, **kwargs: ())
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        2: [_intent("a2", target=TARGET + "/api/x", retry_of="a1")],
        3: [_intent("a3", target=TARGET + "/api/x", retry_of="a1")],
        4: [_intent("z4")],
    }
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
    run = _engine_run(rounds, worker, **NO_FLOOR)
    assert worker.started == ["a1"]
    assert [event.intent_id for event in run.events_of(SKIPPED)] == ["a2", "a3"]
    assert (run.result.status.value, run.result.stop_reason.value) == (
        "completed", "planner_completed")
    assert run.result.objective_outcome.value == "incomplete"


# =========================================================================== assembled run


def test_assembled_run_keeps_the_request_and_publishes_a_report_v2_finding(tmp_path):
    """Real AgentLoop, tool registry, host masking and reporters; only the model is scripted."""
    review = {
        **REVIEW_ARGS, "verdict": "REVIEW", "target": f"{APP_TARGET}/",
        "retry_requested": True, "retry_reason": "auth_expired",
        "retry_hint": {"precondition": "fresh-session"},
    }
    harness, _model = _harness(
        tmp_path, [_calls(ToolCall("c1", "report_finding", review)), _text("done")])
    output = harness.run("check the search endpoint")
    (finding,) = output.result.findings
    assert type(finding) is RetryRequestFinding
    assert (finding.retry_reason, finding.retry_hint) == (
        "auth_expired", {"precondition": "fresh-session"})
    # The worker's own event log records the request next to the finding.
    (logged,) = _events(output, "finding")
    assert (logged["finding"]["retry_requested"], logged["finding"]["retry_reason"]) == (
        True, "auth_expired")
    # The published report keeps the closed report-v2 finding object.
    report = json.loads(output.reports["json"].read_text(encoding="utf-8"))
    assert set(report["findings"][0]) <= REPORT_V2_FINDING_KEYS
    schema = json.loads(
        (Path(__file__).resolve().parents[1] / "schemas" / "report-v2.schema.json").read_text())
    Draft202012Validator(schema).validate(report)


# =========================================================================== Astra 6.2 BLOCKs
# Each test below failed on 04c2b88 and passes with its fix; each refusal is paired with an
# allow case so an implementation that always refuses fails too.


# ---- BLOCK 1: host-owned work identity; an unlinked repeat cannot bypass the caps


def _spent_after_one_retry():
    """a1 asked (budget), a2 retried it and asked again: the reason cap of 1 is spent."""
    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    return _ledger(
        [_decision(1, A), _decision(2, retry)],
        [A_ASKS_BUDGET, _summary("a2", 2, _finding(reason="budget_exhausted"))],
    )


def test_block1_an_unlinked_repeat_of_spent_work_is_refused_at_admission():
    ledger = _spent_after_one_retry()
    assert [e.state for e in ledger.entries] == [RetryState.RETRIED, RetryState.CAP_EXHAUSTED]
    # The same work order (target reworded: trailing slash, upper-case host), no retry_of.
    repeat = _task("u3", target=URL.replace("bank.example", "BANK.example") + "/",
                   max_tool_calls=60)
    assert check_retries([repeat], ledger) == ((0, RetryRejection.WORK_CLOSED),)
    # The paired allow cases: other work (target or profile) and legacy mode are not refused.
    assert check_retries([_task("o3", target=URL + "/other")], ledger) == ()
    assert check_retries([_task("o4", profile_id="sqli_proof")], ledger) == ()
    assert check_retries([repeat], ledger, refuse_repeats=False) == ()


def test_block1_an_unlinked_repeat_of_an_open_request_must_be_linked():
    ledger = _asks("budget_exhausted")
    assert check_retries([_task("u2", max_tool_calls=40)], ledger) == (
        (0, RetryRejection.UNLINKED),)
    assert "retry_of" in rr.RETRY_REJECTION_HINTS[RetryRejection.UNLINKED]
    # Linked, the same change is admitted.
    assert check_retries([_task("u2", retry_of="a1", max_tool_calls=40)], ledger) == ()


def test_block1_an_executed_unlinked_repeat_is_charged_to_the_caps():
    # u2 repeats a1's work in a later round without retry_of (a planner that bypassed the gate)
    # and reports on the same (target, check) key: charged, and a1 stays unanswered.
    repeat = _task("u2", max_tool_calls=40, instructions="reworded, so the gate missed it")
    ledger = _ledger(
        [_decision(1, A), _decision(2, repeat)],
        [A_ASKS_BUDGET, _summary("u2", 2, _finding(reason="budget_exhausted"))],
    )
    assert [(e.request.source_intent_id, e.state, e.retried_by) for e in ledger.entries] == [
        ("a1", RetryState.CAP_EXHAUSTED, ""), ("u2", RetryState.CAP_EXHAUSTED, "")]
    assert (ledger.entries[1].reason_left, ledger.entries[1].target_left) == (0, 2)
    assert retry_request_rows(ledger) == []


def test_block1_engine_skips_an_unlinked_repeat_of_requested_work(monkeypatch):
    monkeypatch.setattr(iterative, "check_retries", lambda *args, **kwargs: ())
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        # a2 hands its worker a1's very work order; b2 is other work.
        2: [_intent("a2", target=TARGET + "/api/x", intent="Inspect a1", task="Do a1",
                    max_tool_calls=4),
            _intent("b2", target=TARGET + "/api/y")],
    }
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
    run = _engine_run(rounds, worker, **NO_FLOOR)
    # The repeat is skipped with its code; the other work of the round runs.
    assert worker.started == ["a1", "b2"]
    assert [(w.intent_id, w.detail) for w in run.result.state.incomplete_work
            if w.intent_id == "a2"] == [("a2", "retry_of:retry_unlinked")]


# ---- BLOCK 2: every executed retry is charged, whatever settled its source first


def test_block2_a_retry_is_charged_after_a_same_round_sibling_resolved_its_source():
    retry = _task("r2", retry_of="a1", max_tool_calls=40)
    sibling = _task("s2", profile_id="sqli_proof")
    decisions = [_decision(1, A), _decision(2, sibling, retry)]
    # The sibling finishes first and decides the key; then the retry runs and asks again.
    summaries = [
        A_ASKS_BUDGET, _summary("s2", 2, _finding(Verdict.FAIL)),
        _summary("r2", 2, _finding(reason="budget_exhausted")),
    ]
    ledger = _ledger(decisions, summaries)
    assert [(e.request.source_intent_id, e.state) for e in ledger.entries] == [
        ("a1", RetryState.RETRIED), ("r2", RetryState.CAP_EXHAUSTED)]
    assert (ledger.entries[1].reason_left, ledger.entries[1].target_left) == (0, 2)
    # The paired allow case: a reason cap of 2 leaves the second request open, with one left.
    wider = _ledger(decisions, summaries, per_reason=2)
    assert retry_request_rows(wider)[0]["retries_left"] == {"reason": 1, "target": 2}


# ---- BLOCK 3: removal is not a change, and the change must survive the budget fit


@pytest.mark.parametrize("reason", ["auth_expired", "precondition_missing"])
@pytest.mark.parametrize(("changes", "accepted"), [
    ({"depends_on": (), "prior_intent_refs": ("seed1",)}, False),    # dropped login1
    ({"depends_on": ("login1",), "prior_intent_refs": ()}, False),   # dropped seed1
    ({"depends_on": (), "prior_intent_refs": ()}, False),
    ({"depends_on": ("login2",), "prior_intent_refs": ()}, True),    # a new login
    ({"candidate_id": "cand_2"}, True),
])
def test_block3_removing_a_precondition_is_not_a_change(reason, changes, accepted):
    source = _task("a1", depends_on=("login1",), prior_intent_refs=("seed1",))
    retry = _task("a2", retry_of="a1", **{
        "depends_on": ("login1",), "prior_intent_refs": ("seed1",), **changes})
    expected = () if accepted else ((0, RetryRejection.UNCHANGED),)
    assert check_retries([retry], _asks(reason, source)) == expected


def test_block3_unchanged_retries_compares_the_fitted_budget():
    ledger = _asks("budget_exhausted")
    fitted_back = _task("a2", retry_of="a1", max_tool_calls=16)      # 40 clamped to 16
    assert rr.unchanged_retries([fitted_back], ledger) == (("a2", RetryRejection.UNCHANGED),)
    assert rr.unchanged_retries([replace(fitted_back, max_tool_calls=17)], ledger) == ()


@pytest.mark.parametrize(("total_tool_calls", "started"), [(2, ["a1"]), (8, ["a1", "a2"])])
def test_block3_engine_refuses_a_retry_the_budget_fit_clamped_back(total_tool_calls, started):
    # a1 had 2 tool calls; a2 asks for 4, which the run's remaining 2 clamp back to 2.
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        2: [_intent("a2", target=TARGET + "/api/x", retry_of="a1", max_tool_calls=4)],
    }
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
    run = _engine_run(rounds, worker, max_total_tool_calls=total_tool_calls, **NO_FLOOR)
    assert worker.started == started
    refused = [(w.intent_id, w.detail) for w in run.result.state.incomplete_work
               if w.detail.startswith("retry_of:")]
    assert refused == ([] if "a2" in started else [("a2", "retry_of:retry_unchanged")])


# ---- BLOCK 4: the lineage admission's original request indexes follow the filtering


def test_block4_a_refused_retry_keeps_the_admission_grant_indexes_consistent(monkeypatch):
    from base_harness.engine.lineage import RoundAdmission

    monkeypatch.setattr(iterative, "check_retries", lambda *args, **kwargs: ())
    granted: list[tuple[int | None, ...]] = []
    original = RoundAdmission.note_granted

    def spy(self, requests, original_indexes):
        granted.append(tuple(original_indexes))
        return original(self, requests, original_indexes)

    monkeypatch.setattr(RoundAdmission, "note_granted", spy)
    seen: list[tuple[tuple[Any, ...], dict[int, tuple[str, ...]]]] = []

    def gate(requests, mapping=None):
        seen.append((tuple(requests), dict(mapping or {})))
        return True

    get_a = {"tool": "http_request", "method": "GET", "url": f"{TARGET}/api/x", "max_calls": 2}
    get_c = {"tool": "http_request", "method": "GET", "url": f"{TARGET}/c", "max_calls": 2}
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        # a2 is an unchanged retry owning request 0; c2 is independent and owns request 1.
        2: {"intents": [_intent("a2", target=TARGET + "/api/x", retry_of="a1"),
                        _intent("c2", target=TARGET + "/c")],
            "permission_requests": [get_a, get_c],
            "permission_intents": {"0": ["a2"], "1": ["c2"]}},
    }
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
    run = _engine_run(rounds, worker, gate=gate, **NO_FLOOR)
    assert worker.started == ["a1", "c2"]
    # The gate saw only c2's request; the grant is recorded under its ORIGINAL index 1.
    assert seen == [((get_c,), {0: ("c2",)})]
    assert granted == [(1,)]
    assert [(w.intent_id, w.detail) for w in run.result.state.incomplete_work
            if w.intent_id == "a2"] == [("a2", "retry_of:retry_unchanged")]


# ---- BLOCK 5: one disclosure projection at admission and egress; hints stay private


def test_block5_admission_refuses_a_source_the_payload_withholds():
    host = fx.FakeLineageHost()
    host.add_secret("seed-account")          # the request's hint value is now excluded
    # Egress omits the request ...
    ledger, _ = _round6_ledger()
    assert _unresolved(ledger, host=host)["retry_requests"] == []
    # ... so admission refuses a retry_of naming it, by code only.
    with pytest.raises(PlannerError) as caught:
        _validate([_retry_intent()], host=host)
    assert str(caught.value).startswith("retry_of rejected for intents[0]: retry_source_unknown. ")
    assert "seed-account" not in str(caught.value)
    # The paired allow case: without the exclusion the same retry is admitted (shown and taken).
    assert _validate([_retry_intent()]).intents[0].retry_of == "r5_params_notices"
    projection = rr.retry_projection(ledger, fx.issue(fx.round6_records(), for_round=6)[0])
    assert [row["source_intent_id"] for row in projection.rows] == ["r5_params_notices"]
    assert projection.withheld == frozenset()


def test_block5_raw_planner_findings_carry_no_retry_hint():
    finding = _finding(reason="precondition_missing", hint={"precondition": "seed-account"})
    (row,) = iterative._planner_findings((finding,))
    assert "retry_hint" not in row
    assert (row["retry_requested"], row["retry_reason"]) == (True, "precondition_missing")
    # A finding without a request is serialized as before.
    assert iterative._planner_findings((_finding(),)) == to_jsonable((_finding(),))


def test_block5_public_vulnerability_export_drops_the_retry_fields():
    from base_harness.report.exporter import _sanitized_vulnerability_payload
    from base_harness.types import VulnerabilityRecord, VulnerabilityStatus

    asking = _finding(reason="precondition_missing", hint={"precondition": "seed-account"})
    for finding in (asking, _finding()):
        payload = _sanitized_vulnerability_payload(VulnerabilityRecord(
            vulnerability_id="v1", run_id="run", intent_id="a1", worker_run_id="w-a1",
            finding=finding, status=VulnerabilityStatus.OPEN,
        ))
        assert set(payload["finding"]) <= REPORT_V2_FINDING_KEYS
        assert "seed-account" not in json.dumps(payload)


def test_block5_worker_masking_drops_a_hint_value_that_is_a_known_secret():
    from base_harness.app import _mask_worker_result
    from base_harness.types import RunResult

    secret = "tok-4f9a-secret-88"
    leaking = _finding(reason="precondition_missing",
                       hint={"precondition": secret, "min_steps": 4})
    clean = _finding(reason="wrong_profile", hint={"recommended_profile": "sqli_proof"})
    result = RunResult("w", "t", StopReason.COMPLETED, "done", (leaking, clean), 1, 0, "a", "b")
    masked = _mask_worker_result(result, (secret,))
    assert [type(item) for item in masked.findings] == [RetryRequestFinding] * 2
    assert masked.findings[0].retry_hint == {"min_steps": 4}
    assert masked.findings[1].retry_hint == {"recommended_profile": "sqli_proof"}
    assert secret not in json.dumps(to_jsonable(masked.findings))


# ---- BLOCK 6: requests reconcile with assessed outcomes, including a later result


def test_block6_a_later_decided_result_in_the_same_summary_settles_its_request():
    both = _summary("a1", 1, _finding(reason="budget_exhausted"), _finding(Verdict.FAIL))
    ledger = _ledger([_decision(1, A)], [both])
    assert [e.state for e in ledger.entries] == [RetryState.RESOLVED]
    assert retry_request_rows(ledger) == []
    # The paired allow case: a decided result for another check keeps the request open.
    other = _summary("a1", 1, _finding(reason="budget_exhausted"),
                     _finding(Verdict.FAIL, check="xss"))
    assert [e.state for e in _ledger([_decision(1, A)], [other]).entries] == [
        RetryState.ACTIVE]


def test_block6_only_an_assessed_decided_outcome_settles_a_request():
    other = _task("b1", profile_id="sqli_proof")
    decisions = [_decision(1, A), _decision(2, other)]
    summaries = [A_ASKS_BUDGET, _summary("b1", 2, _finding(Verdict.FAIL))]
    # The host did not admit b1's FAIL (its assessed verdict is REVIEW): a1 is not settled. b1
    # reported on a1's key without deciding it, so it is charged as a repeat (reason cap 2
    # keeps a1 open with one retry left).
    unadmitted = build_retry_ledger(
        decisions, summaries, max_per_reason=2, max_per_target=3,
        assessed={"a1": {}, "b1": {0: "REVIEW"}},
    )
    assert [(e.state, e.reason_left) for e in unadmitted.entries] == [(RetryState.ACTIVE, 1)]
    admitted = build_retry_ledger(
        decisions, summaries, max_per_reason=1, max_per_target=3,
        assessed={"a1": {}, "b1": {0: "FAIL"}},
    )
    assert [e.state for e in admitted.entries] == [RetryState.RESOLVED]


def test_block6_assessed_verdicts_come_from_the_round_snapshot():
    assessed, *_ = fx.issue(fx.round6_records(), for_round=6)
    assert {k: dict(v) for k, v in rr.assessed_verdicts(assessed).items()} == {
        "r3_recon_notices": {}, "r5_params_notices": {0: "REVIEW"}, "r5_export": {}}
    raw, *_ = fx.issue(fx.round6_records(assurance=False), for_round=6, assurance=False)
    assert rr.assessed_verdicts(raw) is None and rr.assessed_verdicts(None) is None


# =========================================================================== review of 8ff9fba
# Mythos 5.2 F1/F2 and the Astra 6.2 re-review edge cases 3-6. Each failed on 8ff9fba and
# passes with its fix; each refusal is paired with an allow case.


def _projection(*, withheld=(), visible=("a1", "a2", "b1", "quiet1")):
    return rr.RetryProjection(
        rows=(), total=0, withheld=frozenset(withheld), visible=frozenset(visible))


# ---- F1: independent work on the same target and profile is never refused


@pytest.mark.parametrize("work", [
    {"instructions": "Test the sort parameter instead"},           # another parameter
    {"intent": "check xss on search", "task": "check xss on search"},  # another check
])
def test_f1_other_work_on_the_same_target_and_profile_is_not_refused(work):
    other = _task("n2", **work)
    # While a1's request is open ...
    assert check_retries([other], _asks("budget_exhausted")) == ()
    # ... and after its key's retries are spent.
    assert check_retries([other], _spent_after_one_retry()) == ()
    # The paired refusal: a1's own work order, unlinked.
    assert check_retries([_task("n2")], _asks("budget_exhausted")) == (
        (0, RetryRejection.UNLINKED),)


def test_f1_engine_runs_new_work_on_a_target_whose_retries_are_spent():
    # Default planner validation: a1 asks, a2 retries and asks again (the reason cap of 1 is
    # spent), then c3 tests something else on the same target and profile.
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        2: [_intent("a2", target=TARGET + "/api/x", retry_of="a1", max_tool_calls=4)],
        3: [_intent("c3", target=TARGET + "/api/x")],
    }
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,)), "a2": Outcome(findings=(ASK,))})
    run = _engine_run(rounds, worker, **NO_FLOOR)
    assert worker.started == ["a1", "a2", "c3"]
    assert not [w for w in run.result.state.incomplete_work if w.detail.startswith("retry_of:")]
    assert run.result.status.value == "completed"


# ---- F2: a withheld request fences nothing; a hidden intent is unknown, whatever it did


def test_f2_a_withheld_request_does_not_fence_its_work_order():
    ledger = _asks("budget_exhausted")
    repeat = _task("u2")
    assert check_retries([repeat], ledger, projection=_projection(withheld={"a1"})) == ()
    # The paired refusal: disclosed, the same repeat must be linked.
    assert check_retries([repeat], ledger, projection=_projection()) == (
        (0, RetryRejection.UNLINKED),)
    # A spent key behind a withheld request fences nothing either.
    spent = _spent_after_one_retry()
    assert check_retries(
        [_task("u3")], spent, projection=_projection(withheld={"a1", "a2"})) == ()
    assert check_retries([_task("u3")], spent, projection=_projection()) == (
        (0, RetryRejection.WORK_CLOSED),)


def test_f6_a_hidden_intent_is_unknown_whether_or_not_it_asked():
    ledger = _ledger(
        [_decision(1, A, _task("quiet1", target=URL + "/q"))],
        [A_ASKS_BUDGET, _summary("quiet1", 1, _finding(target=URL + "/q"))],
    )
    hidden = _projection(visible=())
    for source in ("a1", "quiet1"):
        retry = _task("n2", retry_of=source, max_tool_calls=40)
        assert check_retries([retry], ledger, projection=hidden) == (
            (0, RetryRejection.SOURCE_UNKNOWN),)
    # Visible, the two get their own codes.
    shown = _projection()
    assert check_retries([_task("n2", retry_of="a1", max_tool_calls=40)], ledger,
                         projection=shown) == ()
    assert check_retries([_task("n2", retry_of="quiet1", max_tool_calls=40)], ledger,
                         projection=shown) == ((0, RetryRejection.NOT_REQUESTED),)


# ---- edge case 3: an unanswered REVIEW after a spent retry closes the work


def test_edge3_an_unanswered_review_after_a_retry_closes_the_work_order():
    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    decisions = [_decision(1, A), _decision(2, retry)]
    # a2 ran and recorded a plain REVIEW: no new request, nothing decided.
    ledger = _ledger(decisions, [A_ASKS_BUDGET, _summary("a2", 2, _finding())])
    assert [e.state for e in ledger.entries] == [RetryState.RETRIED]
    for repeat in (_task("u3"), _task("u3", max_tool_calls=40)):     # a1's and a2's order
        assert check_retries([repeat], ledger) == ((0, RetryRejection.WORK_CLOSED),)
    assert "final" in rr.RETRY_REJECTION_HINTS[RetryRejection.WORK_CLOSED]
    # The paired allow case: once a decided outcome settles the key, the work is open again.
    settled = _ledger(
        decisions + [_decision(3, _task("b3", profile_id="sqli_proof"))],
        [A_ASKS_BUDGET, _summary("a2", 2, _finding()), _summary("b3", 3, _finding(Verdict.FAIL))],
    )
    assert check_retries([_task("u4")], settled) == ()


# ---- edge case 4: a retry whose worker raised is charged


def test_edge4_a_retry_whose_worker_raised_is_charged_to_both_caps():
    from base_harness.types import IncompleteWork

    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    decisions = [_decision(1, A), _decision(2, retry)]
    raised = IncompleteWork("a2", 2, "worker_error", "RuntimeError: boom")
    ledger = build_retry_ledger(
        decisions, [A_ASKS_BUDGET], max_per_reason=1, max_per_target=3, incomplete=[raised])
    (entry,) = ledger.entries
    # Charged (the reason cap of 1 is spent) but not answered: a1 is not RETRIED.
    assert (entry.state, entry.reason_left, entry.target_left, entry.retried_by) == (
        RetryState.CAP_EXHAUSTED, 0, 2, "")
    # The paired allow case: a retry that never started spends nothing.
    for reason in ("timeout", "skipped", "cancelled", "input_unavailable"):
        idle = build_retry_ledger(
            decisions, [A_ASKS_BUDGET], max_per_reason=1, max_per_target=3,
            incomplete=[IncompleteWork("a2", 2, reason)])
        assert idle.entries[0].state is RetryState.ACTIVE, reason


class _RaisingWorker(ScriptWorker):
    def __init__(self, outcomes, raises):
        super().__init__(outcomes)
        self.raises = set(raises)

    def execute_intent(self, intent, **kwargs):
        if intent.id in self.raises:
            with self._lock:
                self.started.append(intent.id)
            raise RuntimeError("worker crashed")
        return super().execute_intent(intent, **kwargs)


def test_edge4_engine_charges_a_retry_whose_worker_raised():
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        2: [_intent("a2", target=TARGET + "/api/x", retry_of="a1", max_tool_calls=4)],
        3: [_intent("z3")],
    }
    worker = _RaisingWorker({"a1": Outcome(findings=(ASK,))}, {"a2"})
    run = _engine_run(rounds, worker, **NO_FLOOR)
    assert [(w.intent_id, w.reason) for w in run.result.state.incomplete_work
            if w.intent_id == "a2"] == [("a2", "worker_error")]
    # The planner of round 3 is no longer offered a1: its single budget retry was spent.
    unresolved = run.payload(3)["lineage_unresolved"]
    assert (unresolved["retry_requests"], unresolved["retry_requests_total"]) == ([], 0)
    ledger = iterative.retry_ledger(
        replace(LSPEC, constraints=RunConstraints()), run.result.state)
    assert [(e.state, e.reason_left) for e in ledger.entries] == [
        (RetryState.CAP_EXHAUSTED, 0)]


# ---- edge case 5: a post-fit refusal withdraws the grant it was given


def test_edge5_a_post_fit_refusal_withdraws_its_grant(monkeypatch):
    from base_harness.engine import runtime as runtime_module
    from base_harness.engine.permissions import GrantWithdrawal

    fenced: list[tuple[tuple[Any, ...], int]] = []

    def fence(requests, position):
        fenced.append((tuple(requests), position))
        return GrantWithdrawal(grants=1, max_calls=2, used_calls=0, withdrawn_calls=2)

    original_init = runtime_module.ExplorationEngine.__init__

    def init(self, *args, **kwargs):
        kwargs.setdefault("grant_fence", fence)
        original_init(self, *args, **kwargs)

    monkeypatch.setattr(runtime_module.ExplorationEngine, "__init__", init)
    get_x = {"tool": "http_request", "method": "GET", "url": f"{TARGET}/api/x", "max_calls": 2}
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        # a2 asks for 4 calls; the run's remaining 2 clamp it back to a1's 2 after the gate
        # granted its request.
        2: {"intents": [_intent("a2", target=TARGET + "/api/x", retry_of="a1",
                                max_tool_calls=4)],
            "permission_requests": [get_x], "permission_intents": {"0": ["a2"]}},
    }
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
    run = _engine_run(rounds, worker, gate=lambda requests, mapping=None: True,
                      max_total_tool_calls=2, **NO_FLOOR)
    assert worker.started == ["a1"]
    assert fenced == [((get_x,), 0)]
    (skip,) = [e for e in run.events_of(SKIPPED) if e.intent_id == "a2"]
    assert json.loads(json.dumps(skip.data["permission_fenced"])) == [[0, 2, 0]]
    # The paired allow case: with budget left the retry runs and nothing is withdrawn.
    fenced.clear()
    allowed = _engine_run(rounds, ScriptWorker({"a1": Outcome(findings=(ASK,))}),
                          gate=lambda requests, mapping=None: True,
                          max_total_tool_calls=8, **NO_FLOOR)
    assert allowed.worker.started == ["a1", "a2"] and fenced == []


def test_f5_a_post_fit_refusal_of_every_kept_intent_keeps_the_budget_drops():
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        # Two intents fit one remaining slot: b2 is dropped for budget, a2 is clamped back.
        2: [_intent("a2", target=TARGET + "/api/x", retry_of="a1", max_tool_calls=4),
            _intent("b2", target=TARGET + "/api/y")],
    }
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
    run = _engine_run(rounds, worker, max_total_intents=2, max_total_tool_calls=2, **NO_FLOOR)
    assert worker.started == ["a1"]
    skips = [(e.intent_id, e.data["reason"]) for e in run.events_of(SKIPPED)]
    assert ("a2", "input_unavailable") in skips and ("b2", "budget") in skips
    assert ("b2", "budget") in {(w.intent_id, w.reason) for w in run.result.state.incomplete_work}


# ---- edge case 6: an excluded check never reaches the planner row


def test_edge6_an_excluded_check_is_shown_as_other():
    ledger, _ = _round6_ledger()
    host = fx.FakeLineageHost()
    host.add_secret("sqli")
    (row,) = _unresolved(ledger, host=host)["retry_requests"]
    assert row["check"] == "other" and "sqli" not in json.dumps(row)
    # The paired allow case: not excluded, the check is shown.
    assert _unresolved(ledger)["retry_requests"][0]["check"] == "sqli"


# ---- non-blocking findings of the same review


def test_f3_an_intent_missing_from_the_assessed_view_decides_nothing():
    other = _task("b1", profile_id="sqli_proof")
    decisions = [_decision(1, A), _decision(2, other)]
    summaries = [A_ASKS_BUDGET, _summary("b1", 2, _finding(Verdict.FAIL))]
    missing = build_retry_ledger(
        decisions, summaries, max_per_reason=2, max_per_target=3, assessed={"a1": {}})
    assert missing.entries[0].state is RetryState.ACTIVE
    raw = build_retry_ledger(decisions, summaries, max_per_reason=2, max_per_target=3)
    assert raw.entries[0].state is RetryState.RESOLVED


def test_f4_one_target_normalization_for_keys_and_the_retry_target():
    ledger = _asks("budget_exhausted")
    slash = _task("a2", retry_of="a1", max_tool_calls=40, target=URL + "/")
    assert check_retries([slash], ledger) == ()
    moved = _task("a2", retry_of="a1", max_tool_calls=40, target=URL + "/other")
    assert check_retries([moved], ledger) == ((0, RetryRejection.TARGET_CHANGED),)
    decided = _ledger(
        [_decision(1, A), _decision(2, _task("b2", profile_id="sqli_proof"))],
        [A_ASKS_BUDGET, _summary("b2", 2, _finding(Verdict.FAIL, target=URL + "/"))],
    )
    assert decided.entries[0].state is RetryState.RESOLVED


def test_a_same_round_dependent_of_a_refused_retry_is_skipped(monkeypatch):
    monkeypatch.setattr(iterative, "check_retries", lambda *args, **kwargs: ())
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        2: [_intent("a2", target=TARGET + "/api/x", retry_of="a1"),     # unchanged: refused
            _intent("d2", depends_on=["a2"]), _intent("e2")],
    }
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
    run = _engine_run(rounds, worker, **NO_FLOOR)
    assert worker.started == ["a1", "e2"]
    skips = [(e.intent_id, e.data["reason"]) for e in run.events_of(SKIPPED)]
    assert ("a2", "input_unavailable") in skips and ("d2", "input_unavailable") in skips


# =========================================================================== review of 661325e
# Astra 6.2 verification of 661325e: three residual defects. Each test failed on 661325e and
# passes with its fix; each refusal is paired with an allow case.


def test_f1_case_is_part_of_the_work_order_and_a_two_key_summary_charges_both():
    # Case-sensitive parameter names are different work: no case folding in the identity.
    source = _task("a1", instructions="Test the userId parameter")
    ledger = _asks("budget_exhausted", source)
    other_case = _task("n2", instructions="Test the userid parameter")
    assert check_retries([other_case], ledger) == ()
    same = _task("n2", instructions="Test  the userId\nparameter")      # whitespace only
    assert check_retries([same], ledger) == ((0, RetryRejection.UNLINKED),)
    # A summary that reports undecided findings on two requested keys is charged to both.
    a1, b1 = _task("a1"), _task("b1", instructions="check xss")
    repeat = _task("u2", instructions="reworded repeat of both")
    charged = _ledger(
        [_decision(1, a1, b1), _decision(2, repeat)],
        [A_ASKS_BUDGET, _summary("b1", 1, _finding(reason="budget_exhausted", check="xss")),
         _summary("u2", 2, _finding(), _finding(check="xss"))],
    )
    assert [(e.request.source_intent_id, e.state, e.reason_left, e.target_left)
            for e in charged.entries] == [
        ("a1", RetryState.CAP_EXHAUSTED, 0, 2), ("b1", RetryState.CAP_EXHAUSTED, 0, 2)]
    # The paired allow case: a one-key summary charges only its own key.
    single = _ledger(
        [_decision(1, a1, b1), _decision(2, repeat)],
        [A_ASKS_BUDGET, _summary("b1", 1, _finding(reason="budget_exhausted", check="xss")),
         _summary("u2", 2, _finding(check="xss"))],
    )
    assert [e.state for e in single.entries] == [RetryState.ACTIVE, RetryState.CAP_EXHAUSTED]


def test_f2_a_visible_request_on_the_key_does_not_fence_a_withheld_identity():
    # Two attempts with different work orders asked on the same (target, check) key.
    hidden_work, shown_work = _task("w1", instructions="hidden order"), _task("v1")
    ledger = _ledger(
        [_decision(1, hidden_work, shown_work)],
        [_summary("w1", 1, _finding(reason="budget_exhausted")),
         _summary("v1", 1, _finding(reason="budget_exhausted"))],
        per_reason=2,
    )
    assert [e.state for e in ledger.entries] == [RetryState.ACTIVE, RetryState.ACTIVE]
    projection = rr.RetryProjection(
        rows=(), total=2, withheld=frozenset({"w1"}), visible=frozenset({"w1", "v1"}))
    # w1 is withheld: its work order is fenced by nothing, though v1 shares the key.
    repeat_hidden = _task("n2", instructions="hidden order")
    assert check_retries([repeat_hidden], ledger, projection=projection) == ()
    # The paired refusal: v1's own work order is fenced by v1.
    assert check_retries([_task("n3")], ledger, projection=projection) == (
        (0, RetryRejection.UNLINKED),)


def test_edge5_a_grant_shared_with_a_budget_dropped_intent_is_withdrawn(monkeypatch):
    from base_harness.engine import runtime as runtime_module
    from base_harness.engine.permissions import GrantWithdrawal

    fenced: list[tuple[tuple[Any, ...], int]] = []

    def fence(requests, position):
        fenced.append((tuple(requests), position))
        return GrantWithdrawal(grants=1, max_calls=2, used_calls=0, withdrawn_calls=2)

    original_init = runtime_module.ExplorationEngine.__init__

    def init(self, *args, **kwargs):
        kwargs.setdefault("grant_fence", fence)
        original_init(self, *args, **kwargs)

    monkeypatch.setattr(runtime_module.ExplorationEngine, "__init__", init)
    get_x = {"tool": "http_request", "method": "GET", "url": f"{TARGET}/api/x", "max_calls": 2}
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x")],
        # One request owned by a2 (clamped back to a1's budget after the gate, so refused) and
        # b2 (dropped by the fit: one intent slot is left).
        2: {"intents": [_intent("a2", target=TARGET + "/api/x", retry_of="a1",
                                max_tool_calls=4),
                        _intent("b2", target=TARGET + "/api/x")],
            "permission_requests": [get_x], "permission_intents": {"0": ["a2", "b2"]}},
    }

    def run(**budget: Any):
        fenced.clear()
        worker = ScriptWorker({"a1": Outcome(findings=(ASK,))})
        return _engine_run(rounds, worker, gate=lambda requests, mapping=None: True,
                           **budget, **NO_FLOOR)

    refused = run(max_total_intents=2, max_total_tool_calls=2)
    assert refused.worker.started == ["a1"]
    skips = {(e.intent_id, e.data["reason"]) for e in refused.events_of(SKIPPED)}
    assert {("a2", "input_unavailable"), ("b2", "budget")} <= skips
    assert fenced == [((get_x,), 0)]
    # The paired allow case: with budget left both run and nothing is withdrawn.
    allowed = run(max_total_intents=8, max_total_tool_calls=8)
    assert allowed.worker.started[:1] == ["a1"] and "a2" in allowed.worker.started
    assert fenced == []


def test_f1_an_inheriting_retry_does_not_shadow_an_independent_key():
    # alpha = (URL, sqli): a1 asks. beta = (URL, xss): b1 asks independently. a2 retries a1,
    # reports on beta and asks again: its request inherits alpha. u3, unlinked, then reports
    # undecided findings on both keys and must be charged once to alpha and once to beta.
    a1, b1 = _task("a1"), _task("b1", instructions="check xss")
    a2 = _task("a2", retry_of="a1", max_tool_calls=40)
    u3 = _task("u3", instructions="reworded repeat of both")
    summaries = [
        A_ASKS_BUDGET, _summary("b1", 1, _finding(reason="budget_exhausted", check="xss")),
        _summary("a2", 2, _finding(reason="budget_exhausted", check="xss")),
    ]
    decisions = [_decision(1, a1, b1), _decision(2, a2), _decision(3, u3)]
    before = _ledger(decisions, summaries, per_reason=5)
    after = _ledger(decisions, summaries + [
        _summary("u3", 3, _finding(), _finding(check="xss"))], per_reason=5)

    def left(ledger):
        return {e.request.source_intent_id: (e.request.key[1], e.target_left)
                for e in ledger.entries}

    assert left(before) == {"a1": ("sqli", 2), "b1": ("xss", 3), "a2": ("sqli", 2)}
    assert left(after) == {"a1": ("sqli", 1), "b1": ("xss", 2), "a2": ("sqli", 1)}


# =========================================================================== ENH-02 review


def test_a_budget_floor_applies_when_the_intent_maxima_are_unknown():
    # ENH-02 review (retry_requests.py:711): a ledger built without the planner's per-intent
    # maxima kept no floor, so a 16 -> 17 retry answered a request that said 40 were needed.
    ledger = build_retry_ledger(
        [_decision(1, A)],
        [_summary("a1", 1, _finding(
            reason="budget_exhausted", hint={"min_steps": 10, "min_tool_calls": 40}))],
        max_per_reason=1, max_per_target=3,
    )
    assert (ledger.max_intent_steps, ledger.max_intent_tool_calls) == (None, None)
    entry = ledger.entry("a1")
    assert entry is not None
    assert rr.budget_floor(entry.request, ledger) == (10, 40)
    assert check_retries([_task("a2", retry_of="a1", max_tool_calls=17)], ledger) == (
        (0, RetryRejection.UNCHANGED),)
    assert rr.unchanged_retries(
        [_task("a2", retry_of="a1", max_steps=10, max_tool_calls=39)], ledger) == (
        ("a2", RetryRejection.UNCHANGED),)
    # The pair: the hint as listed is accepted.
    assert check_retries(
        [_task("a2", retry_of="a1", max_steps=10, max_tool_calls=40)], ledger) == ()


def test_dependents_of_follows_depends_on_transitively_in_batch_order():
    batch = [
        _task("e2", depends_on=("d2",)), _task("r2"), _task("d2", depends_on=("r2",)),
        _task("i2"), _task("j2", depends_on=("i2",)),
    ]
    assert rr.dependents_of(batch, {"r2"}) == ("e2", "d2")
    assert rr.dependents_of(batch, {"i2"}) == ("j2",)
    assert rr.dependents_of(batch, set()) == ()


def test_the_retry_filter_drops_every_dependent_of_a_refused_retry_and_its_request():
    # ENH-02 review BLOCK 1: a dependent of a refused intent stayed in the decision, reached
    # the permission gate and was granted, then could never start.
    ledger = _ledger([_decision(1, A)], [A_ASKS_BUDGET])
    refused = _task("a2", retry_of="a1", max_tool_calls=17)          # below the floor of 40
    child = _task("d2", target=URL + "/d", depends_on=("a2",))
    grandchild = _task("g2", target=URL + "/g", depends_on=("d2",))
    free = _task("f2", target=URL + "/f")
    decision = replace(
        _decision(2, refused, child, grandchild, free),
        permission_requests=({"url": "d"}, {"url": "g"}, {"url": "f"}),
        permission_intents={0: ("d2",), 1: ("g2", "f2"), 2: ("f2",)},
    )
    result = without_rejected_retries(decision, ledger, refuse_repeats=False)
    assert result.refused == (
        ("a2", RetryRejection.UNCHANGED),
        ("d2", RetryRejection.DEPENDENCY_REFUSED),
        ("g2", RetryRejection.DEPENDENCY_REFUSED),
    )
    assert [task.id for task in result.decision.intents] == ["f2"]
    assert result.decision.permission_requests == ({"url": "g"}, {"url": "f"})
    assert dict(result.decision.permission_intents) == {0: ("f2",), 1: ("f2",)}
    assert result.kept_requests == (1, 2)
    assert RetryRejection.DEPENDENCY_REFUSED.value == "retry_dependency_refused"
    assert rr.retry_skip_detail(RetryRejection.DEPENDENCY_REFUSED) == (
        "retry_of:retry_dependency_refused")
    assert RetryRejection.DEPENDENCY_REFUSED in rr.RETRY_REJECTION_HINTS



# =========================================================================== Iter42 supersession
# RFC §1.5 "Retry ledger": a request whose source finding a later host-settled result superseded
# becomes RESOLVED; charging, caps and settled keys are those of the same run without it.


def _superseded_twins():
    """a1 and b1 each ask on their own key; c1 then reports on a1's key without deciding it,
    so a1 is charged a repeat. Returns (plain ledger, ledger with a1's request superseded)."""
    b1 = _task("b1", target=URL + "?b=1")
    c1 = _task("c1", instructions="look again")
    decisions = [_decision(1, A, b1), _decision(2, c1)]
    summaries = [
        A_ASKS_BUDGET,
        _summary("b1", 1, _finding(reason="budget_exhausted", target=URL + "?b=1")),
        _summary("c1", 2, _finding(Verdict.REVIEW)),
    ]
    plain = _ledger(decisions, summaries, per_reason=2)
    superseded = build_retry_ledger(
        decisions, summaries, max_per_reason=2, max_per_target=3, superseded={("a1", 0)})
    return plain, superseded


def test_a_superseded_source_is_resolved_and_nothing_else_changes():
    plain, superseded = _superseded_twins()
    states = lambda ledger: {  # noqa: E731
        item.request.source_intent_id: item.state for item in ledger.entries}
    assert states(plain) == {"a1": RetryState.ACTIVE, "b1": RetryState.ACTIVE}
    # The non-superseded twin stays open: an always-resolve implementation fails here.
    assert states(superseded) == {"a1": RetryState.RESOLVED, "b1": RetryState.ACTIVE}
    # c1's repeat is still charged to a1's key, and the caps and fences are unchanged.
    a1 = superseded.entry("a1")
    assert (a1.reason_left, a1.target_left) == (1, 2) == (
        plain.entry("a1").reason_left, plain.entry("a1").target_left)
    assert superseded.settled_keys == plain.settled_keys == frozenset()
    assert superseded.work_sources == plain.work_sources
    assert [row["source_intent_id"] for row in retry_request_rows(superseded)] == ["b1"]


def test_superseding_another_finding_of_the_source_intent_leaves_the_request_open():
    summary = _summary("a1", 1, _finding(Verdict.REVIEW),
                       _finding(reason="budget_exhausted", hint={"min_tool_calls": 40}))
    ledger = build_retry_ledger([_decision(1, A)], [summary], max_per_reason=1,
                                max_per_target=3, superseded={("a1", 0)})
    assert [item.state for item in ledger.entries] == [RetryState.ACTIVE]
    asked = build_retry_ledger([_decision(1, A)], [summary], max_per_reason=1,
                               max_per_target=3, superseded={("a1", 1)})
    assert [item.state for item in asked.entries] == [RetryState.RESOLVED]


def test_a_retried_request_stays_retried_when_its_source_is_superseded():
    retry = _task("a2", retry_of="a1", max_tool_calls=40)
    summaries = [A_ASKS_BUDGET, _summary("a2", 2, _finding(Verdict.REVIEW))]
    ledger = build_retry_ledger([_decision(1, A), _decision(2, retry)], summaries,
                                max_per_reason=1, max_per_target=3, superseded={("a1", 0)})
    assert [(item.state, item.retried_by) for item in ledger.entries] == [
        (RetryState.RETRIED, "a2")]


def test_superseded_sources_maps_flat_positions_and_fails_closed_on_misalignment():
    summaries = [
        _summary("a1", 1, _finding(), _finding()),
        _summary("b1", 1),
        _summary("c1", 2, _finding()),
    ]
    assert rr.superseded_sources(summaries, 3, (1, 2)) == frozenset({("a1", 1), ("c1", 0)})
    assert rr.superseded_sources(summaries, 3, ()) == frozenset()
    # A flat list that is not the summaries' findings in order cannot be attributed.
    assert rr.superseded_sources(summaries, 4, (1,)) == frozenset()


def test_planner_retry_ledger_reads_the_state_superseded_positions():
    from base_harness.types import ExplorationState, ObjectiveSpec

    state = ExplorationState(
        run_id="run", decisions=(_decision(1, A),), summaries=(A_ASKS_BUDGET,),
        findings=A_ASKS_BUDGET.findings,
    )
    spec = ObjectiveSpec("x")
    assert [e.state for e in iterative.retry_ledger(spec, state).entries] == [RetryState.ACTIVE]
    closed = replace(state, superseded_finding_indexes=(0,))
    assert [e.state for e in iterative.retry_ledger(spec, closed).entries] == [
        RetryState.RESOLVED]


def _superseding(monkeypatch):
    """Make the run's supersession link a1's REVIEW to b1's row (the rules themselves are
    covered in test_supersession.py); everything after the link is the real engine path."""
    from base_harness.engine import run_state

    def links(rows, tasks, subjects=None):
        a1 = [row.vulnerability_id for row in rows if row.intent_id == "a1"]
        b1 = [row.vulnerability_id for row in rows if row.intent_id == "b1"]
        return (SupersessionLink(a1[0], b1[0], "settled", "host_subject"),) if a1 and b1 else ()

    monkeypatch.setattr(run_state, "links_for_records", links)


def _superseded_run(**engine: Any):
    worker = ScriptWorker({"a1": Outcome(findings=(ASK,)), "b1": Outcome(findings=(DECIDED,))})
    rounds = {
        1: [_intent("a1", target=TARGET + "/api/x"), _intent("b1", target=TARGET + "/api/y")],
        2: [_intent("z2")],
    }
    return _engine_run(rounds, worker, assurance=True, **NO_FLOOR, **engine)


def test_engine_a_superseded_source_leaves_open_requests_and_planner_findings(monkeypatch):
    open_run = _superseded_run()
    payload = open_run.payload(2)
    assert [row["source_intent_id"] for row in payload["lineage_unresolved"]["retry_requests"]
            ] == ["a1"]
    assert "findings_superseded_count" not in payload
    assert [row["title"] for row in payload["findings"]] == [ASK.title, DECIDED.title]

    _superseding(monkeypatch)
    run = _superseded_run()
    payload = run.payload(2)
    assert payload["lineage_unresolved"]["retry_requests"] == []
    assert payload["lineage_unresolved"]["retry_requests_total"] == 0
    assert payload["findings_superseded_count"] == 1
    assert [row["title"] for row in payload["findings"]] == [DECIDED.title]
    # Planner projection only: the published state carries no superseded positions.
    assert run.result.state.superseded_finding_indexes == ()
    assert "superseded_finding_indexes" not in to_jsonable(run.result.state)
