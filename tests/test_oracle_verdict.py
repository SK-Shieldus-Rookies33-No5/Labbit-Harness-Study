"""Oracle verdict table: one input per row of design 6.2, and the order of the rows.

Contract owner: tools/builtin/oracle/verdict.py. If it breaks, a reviewer sees a block or a
timeout reported as PASS, or a receipt the records do not bear out reported as FAIL. Expected
values are the rows of the design table. Each refusal has an allow case beside it, so a
`decide` that always answers REVIEW fails too.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from oracle_records import CALL, PARAM, baseline, children, receipt, record, replay

from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS, SQLI_CONTEXTS
from base_harness.tools.builtin.oracle.verdict import (
    REVIEW_CLASSES,
    GatewayCounters,
    OracleRun,
    RunnerReport,
    decide,
)
from base_harness.types import Verdict

KINDS = sorted(ORACLE_KINDS)
PASSING = [kind for kind in KINDS if ORACLE_KINDS[kind].negative == "scoped_pass"]
N = 3


def _run(kind: str = "reflection", *, signal: bool = False, n: int = N, **changes) -> OracleRun:
    """A complete run: verified N/N with the signal recorded, or a clean negative."""
    spec = ORACLE_KINDS[kind]
    run = OracleRun(
        spec=spec, n=n, target_param=PARAM, baseline=baseline(), replay=replay(),
        children=children(spec, n, signal=signal),
        counters=GatewayCounters(admitted=len(children(spec, n, signal=signal))),
        runner=RunnerReport(
            receipt=receipt("verified", n, n, spec.receipt_kind) if signal
            else receipt("candidate", 0, n),
            return_code=0,
        ),
    )
    return replace(run, **changes)


def _outcome(run: OracleRun) -> tuple[str, str]:
    decision = decide(run)
    return decision.verdict.value, decision.reason_code


# --------------------------------------------------------------------------- the two verdicts


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("n", [2, 3])
def test_row_9_fail_needs_the_receipt_and_the_recorded_signal(kind: str, n: int) -> None:
    run = _run(kind, signal=True, n=n)
    decision = decide(run)
    assert (decision.verdict, decision.reason_code, decision.review_class) == (
        Verdict.FAIL, "ORACLE_VERIFIED", "")
    # Evidence: the baseline replay first, then the decisive records of the N attempts.
    spec = ORACLE_KINDS[kind]
    per_attempt = spec.attack_requests_per_attempt + spec.control_requests_per_attempt
    assert decision.evidence_call_ids[0] == CALL
    assert len(decision.evidence_call_ids) == 1 + n * per_attempt
    assert len(set(decision.evidence_call_ids)) == len(decision.evidence_call_ids)
    assert set(decision.evidence_call_ids[1:]) <= {c["transaction_id"] for c in run.children}
    assert decision.missing_evidence == () and decision.limitations
    assert f"verified {n}/{n}" in decision.rationale


@pytest.mark.parametrize("kind", PASSING)
def test_row_16_clean_negative_is_a_scoped_pass(kind: str) -> None:
    run = _run(kind)
    decision = decide(run)
    assert (decision.verdict, decision.reason_code, decision.review_class) == (
        Verdict.PASS, "NO_ORACLE_SIGNAL_IN_SCOPE", "")
    # Evidence: the baseline replay and every child request.
    assert decision.evidence_call_ids == (
        CALL, *(child["transaction_id"] for child in run.children))
    assert decision.missing_evidence == ()
    # AC-4: a PASS always states how narrow it is.
    assert len(decision.limitations) == 2
    assert "`q`" in decision.limitations[0] and "한정됩니다" in decision.limitations[0]
    assert "차단 페이지" in decision.limitations[1]


def test_row_17_sqli_clean_negative_is_review_not_pass() -> None:
    """O-1: three string contexts are too narrow for a specialist PASS on check sqli."""
    decision = decide(_run("sqli"))
    assert (decision.verdict, decision.reason_code, decision.review_class) == (
        Verdict.REVIEW, "UNVERIFIED_CANDIDATE:ORACLE_NO_SIGNAL", "UNVERIFIED_CANDIDATE")
    assert any("sqli_proof" in step for step in decision.next_checks)
    assert decision.missing_evidence
    # Paired: the same kind with its signal recorded is a FAIL.
    assert _outcome(_run("sqli", signal=True)) == ("FAIL", "ORACLE_VERIFIED")


# --------------------------------------------------------------------------- rows 1 to 8


def _no_response(**kwargs):
    return replay(responded=False, **kwargs)


ROWS_BEFORE_THE_RECEIPT = {
    # row: (changes to a run that would otherwise FAIL, expected reason code)
    "01_baseline_masked": ({"baseline_replayable": False, "replay": None, "children": (),
                            "runner": None},
                           "UNVERIFIED_CANDIDATE:BASELINE_NOT_REPLAYABLE"),
    "02_replay_not_sent": ({"replay": None}, "NOT_OBSERVABLE:BASELINE_UNREACHABLE"),
    "02_replay_transport_error": ({"replay": _no_response(error="ConnectError")},
                                  "NOT_OBSERVABLE:BASELINE_UNREACHABLE"),
    "02_replay_timeout": ({"replay": _no_response(error="ReadTimeout", timeout=True)},
                          "NOT_OBSERVABLE:BASELINE_UNREACHABLE"),
    "03_replay_403": ({"replay": replay(status=403)}, "BLOCKED_BY_WAF:BASELINE_BLOCKED"),
    "03_replay_406": ({"replay": replay(status=406)}, "BLOCKED_BY_WAF:BASELINE_BLOCKED"),
    "03_replay_429": ({"replay": replay(status=429)}, "BLOCKED_BY_WAF:BASELINE_BLOCKED"),
    "04_replay_302": ({"replay": replay(status=302, location="/login")},
                      "NOT_OBSERVABLE:BASELINE_NOT_REPRODUCED"),
    "04_replay_401": ({"replay": replay(status=401)},
                      "NOT_OBSERVABLE:BASELINE_NOT_REPRODUCED"),
    "05_runner_timeout": ({"runner": RunnerReport(timed_out=True)},
                          "NOT_OBSERVABLE:ORACLE_TIMEOUT"),
    "06_runner_crashed": ({"runner": RunnerReport(error="ORACLE_EXECUTION_FAILED",
                                                  return_code=1)},
                          "NOT_OBSERVABLE:ORACLE_EXECUTION_FAILED"),
    "06_runner_not_ok": ({"runner": RunnerReport(error="ORACLE_EXECUTION_FAILED",
                                                 return_code=0)},
                         "NOT_OBSERVABLE:ORACLE_EXECUTION_FAILED"),
    "06_runner_output_invalid": ({"runner": RunnerReport(error="ORACLE_OUTPUT_INVALID",
                                                         return_code=0)},
                                 "NOT_OBSERVABLE:ORACLE_OUTPUT_INVALID"),
    "06_runner_never_started": ({"runner": None}, "NOT_OBSERVABLE:ORACLE_EXECUTION_FAILED"),
    "06_runner_without_receipt": ({"runner": RunnerReport(return_code=0)},
                                  "NOT_OBSERVABLE:ORACLE_EXECUTION_FAILED"),
    "07_scope_violation": ({"counters": GatewayCounters(
        admitted=3, denied=1, scope_violation="blocked gateway request GET /admin")},
        "NOT_OBSERVABLE:ORACLE_SCOPE_VIOLATION_BLOCKED"),
    "08_budget_exceeded": ({"counters": GatewayCounters(
        admitted=3, denied=1, budget_exceeded=True)},
        "NOT_OBSERVABLE:ORACLE_REQUEST_BUDGET_EXCEEDED"),
}


@pytest.mark.parametrize("row", sorted(ROWS_BEFORE_THE_RECEIPT))
@pytest.mark.parametrize("kind", KINDS)
def test_rows_1_to_8_are_review_even_with_a_verified_receipt(row: str, kind: str) -> None:
    """Each condition overrides a run that is otherwise a complete, verified FAIL."""
    changes, reason = ROWS_BEFORE_THE_RECEIPT[row]
    control = _run(kind, signal=True)
    assert _outcome(control) == ("FAIL", "ORACLE_VERIFIED")
    decision = decide(replace(control, **changes))
    assert (decision.verdict.value, decision.reason_code) == ("REVIEW", reason)
    assert decision.review_class == reason.split(":")[0]
    assert decision.missing_evidence and decision.limitations


def test_row_4_follows_the_recorded_baseline_status() -> None:
    """The replay is compared with the recorded status, not with 200."""
    recorded_404 = _run(baseline=baseline(status=404), replay=replay(status=404))
    assert _outcome(recorded_404) == ("PASS", "NO_ORACLE_SIGNAL_IN_SCOPE")
    assert _outcome(replace(recorded_404, replay=replay(status=200))) == (
        "REVIEW", "NOT_OBSERVABLE:BASELINE_NOT_REPRODUCED")


# --------------------------------------------------------------------------- rows 10 to 15


def _replace_child(run: OracleRun, index: int, **kwargs) -> OracleRun:
    kids = list(run.children)
    old = kids[index]
    value = next(q["value"] for q in old["request"]["query"] if q["name"] == PARAM)
    kids[index] = record(old["transaction_id"], value, **kwargs)
    return replace(run, children=tuple(kids))


@pytest.mark.parametrize("kind", KINDS)
def test_row_10_verified_receipt_without_the_recorded_signal_is_not_a_fail(kind: str) -> None:
    """AC-3: a runner that claims verified cannot make a FAIL the records do not show."""
    spec = ORACLE_KINDS[kind]
    claimed = RunnerReport(receipt=receipt("verified", N, N, spec.receipt_kind), return_code=0)
    expected = ("REVIEW", "UNVERIFIED_CANDIDATE:ORACLE_EVIDENCE_MISMATCH")
    # No request was recorded at all (the child talked to something else, or to nothing).
    assert _outcome(_run(kind, runner=claimed, children=())) == expected
    # Every request was recorded, but the responses do not hold the signal.
    assert _outcome(_run(kind, runner=claimed)) == expected
    # The signal is recorded for fewer attempts than N.
    signal = _run(kind, signal=True)
    per_attempt = spec.attack_requests_per_attempt + spec.control_requests_per_attempt
    assert _outcome(replace(signal, children=signal.children[:-per_attempt])) == expected
    # The receipt's own counts do not add up to N of N.
    for successes, attempts in ((N - 1, N), (N, N + 1), (2, 2)):
        off = RunnerReport(
            receipt=receipt("verified", successes, attempts, spec.receipt_kind), return_code=0)
        assert _outcome(replace(signal, runner=off)) == expected
    assert _outcome(signal) == ("FAIL", "ORACLE_VERIFIED")


@pytest.mark.parametrize("verdict", ["candidate", "refuted"])
def test_row_11_partial_successes_are_not_reproducible(verdict: str) -> None:
    partial = RunnerReport(receipt=receipt(verdict, 1, N), return_code=0)
    assert _outcome(_run(runner=partial)) == (
        "REVIEW", "UNVERIFIED_CANDIDATE:ORACLE_NOT_REPRODUCIBLE")
    # `refuted` is reserved by ptai; with no success it is read like `candidate`.
    none = RunnerReport(receipt=receipt(verdict, 0, N), return_code=0)
    assert _outcome(_run(runner=none)) == ("PASS", "NO_ORACLE_SIGNAL_IN_SCOPE")


@pytest.mark.parametrize("status", [403, 406, 429])
@pytest.mark.parametrize("kind", KINDS)
def test_row_12_blocked_attack_request_is_blocked_by_waf(kind: str, status: int) -> None:
    run = _replace_child(_run(kind), 0, status=status, body="Request blocked")
    assert _outcome(run) == ("REVIEW", "BLOCKED_BY_WAF:ATTACK_BLOCKED")
    assert str(status) in decide(run).rationale


RESPONSE_NOT_OBSERVED_CASES = {
    "no_response": {"responded": False, "error": "ConnectError"},
    "timeout": {"responded": False, "error": "ReadTimeout", "timeout": True},
    "502": {"status": 502}, "503": {"status": 503}, "504": {"status": 504},
    "truncated_body": {"truncated": True},
}


@pytest.mark.parametrize("case", sorted(RESPONSE_NOT_OBSERVED_CASES))
@pytest.mark.parametrize("kind", KINDS)
def test_row_13_incomplete_response_is_not_observable(kind: str, case: str) -> None:
    run = _replace_child(_run(kind), -1, **RESPONSE_NOT_OBSERVED_CASES[case])
    assert _outcome(run) == ("REVIEW", "NOT_OBSERVABLE:RESPONSE_NOT_OBSERVED")


def test_row_13_also_reads_the_gateway_upstream_error_counter() -> None:
    run = _run(counters=GatewayCounters(admitted=N, upstream_errors=1))
    assert _outcome(run) == ("REVIEW", "NOT_OBSERVABLE:RESPONSE_NOT_OBSERVED")


@pytest.mark.parametrize("kind", KINDS)
def test_row_14_missing_requests_are_never_a_negative(kind: str) -> None:
    clean = _run(kind)
    expected = ("REVIEW", "NOT_OBSERVABLE:ORACLE_REQUESTS_MISSING")
    assert _outcome(replace(clean, children=clean.children[:-1])) == expected
    assert _outcome(replace(clean, children=())) == expected
    # The right number of requests, but one expected input replaced by something else.
    kids = list(clean.children)
    kids[0] = record(kids[0]["transaction_id"], "something-else")
    assert _outcome(replace(clean, children=tuple(kids))) == expected


def test_row_14_counts_each_sqli_context() -> None:
    """Requests of one context repeated do not stand in for the two contexts never sent."""
    clean = _run("sqli")
    first = [c for c in clean.children
             if c["request"]["query"][0]["value"] in SQLI_CONTEXTS[0]]
    padded = tuple(
        record(f"{CALL}.http.{i + 1:04d}", item["request"]["query"][0]["value"], body="no rows")
        for i, item in enumerate(first * 3)
    )
    assert len(padded) == len(clean.children)
    assert _outcome(replace(clean, children=padded)) == (
        "REVIEW", "NOT_OBSERVABLE:ORACLE_REQUESTS_MISSING")


@pytest.mark.parametrize("kind", KINDS)
def test_row_15_recorded_signal_the_oracle_did_not_report(kind: str) -> None:
    spec = ORACLE_KINDS[kind]
    run = _run(kind, signal=True, runner=RunnerReport(
        receipt=receipt("candidate", 0, N), return_code=0))
    if kind == "sqli":  # a negative sqli run visits all three contexts
        extra = tuple(
            record(f"x{i}", item["request"]["query"][0]["value"], body="no rows")
            for i, item in enumerate(children(spec, N))
        )
        run = replace(run, children=run.children + extra)
    assert _outcome(run) == ("REVIEW", "UNVERIFIED_CANDIDATE:ORACLE_EVIDENCE_MISMATCH")


# --------------------------------------------------------------------------- order and scope


def test_row_9_precedes_rows_12_and_13_for_an_error_page_signal() -> None:
    """Error-based SSTI: the 500 that renders the marker is the signal, not an obstruction."""
    run = _run("ssti", signal=True)
    kids = tuple(
        record(c["transaction_id"], c["request"]["query"][0]["value"], status=500,
               body=c["response"]["body"]["text"])
        if "104729" in c["request"]["query"][0]["value"] else c
        for c in run.children
    )
    assert _outcome(replace(run, children=kids)) == ("FAIL", "ORACLE_VERIFIED")
    # A FAIL also stands when a later, non-decisive request was blocked.
    extra = record("late", "ptaictlZ9173", status=429)
    assert _outcome(replace(run, children=run.children + (extra,))) == (
        "FAIL", "ORACLE_VERIFIED")


def test_earlier_rows_win_over_later_ones() -> None:
    clean = _run()
    blocked = _replace_child(clean, 0, status=403)
    timed_out = replace(blocked, runner=RunnerReport(timed_out=True))
    assert _outcome(timed_out) == ("REVIEW", "NOT_OBSERVABLE:ORACLE_TIMEOUT")  # 5 before 12
    both = replace(clean, counters=GatewayCounters(scope_violation="x", budget_exceeded=True))
    assert _outcome(both) == ("REVIEW", "NOT_OBSERVABLE:ORACLE_SCOPE_VIOLATION_BLOCKED")
    blocked_and_cut = _replace_child(blocked, 1, truncated=True)
    assert _outcome(blocked_and_cut) == ("REVIEW", "BLOCKED_BY_WAF:ATTACK_BLOCKED")
    cut_and_short = replace(_replace_child(clean, 0, truncated=True),
                            children=_replace_child(clean, 0, truncated=True).children[:-1])
    assert _outcome(cut_and_short) == ("REVIEW", "NOT_OBSERVABLE:RESPONSE_NOT_OBSERVED")
    unreachable_and_blocked = replace(blocked, replay=None)
    assert _outcome(unreachable_and_blocked) == (
        "REVIEW", "NOT_OBSERVABLE:BASELINE_UNREACHABLE")


def _every_review() -> list[OracleRun]:
    runs = [replace(_run(signal=True), **changes)
            for changes, _ in ROWS_BEFORE_THE_RECEIPT.values()]
    runs += [
        _run(runner=RunnerReport(receipt=receipt("verified", N, N, "unescaped_reflection"))),
        _run(runner=RunnerReport(receipt=receipt("candidate", 1, N))),
        _replace_child(_run(), 0, status=403),
        _replace_child(_run(), 0, truncated=True),
        replace(_run(), children=()),
        _run(signal=True, runner=RunnerReport(receipt=receipt("candidate", 0, N))),
        _run("sqli"),
    ]
    return runs


def test_every_review_names_one_of_three_classes_and_what_is_missing() -> None:
    """AC-4: no obstruction is a PASS, and each REVIEW starts with its class."""
    seen = set()
    for run in _every_review():
        decision = decide(run)
        assert decision.verdict is Verdict.REVIEW
        cls, _, detail = decision.reason_code.partition(":")
        assert cls in REVIEW_CLASSES and cls == decision.review_class and detail
        assert decision.missing_evidence
        seen.add(cls)
    assert seen == set(REVIEW_CLASSES)


def test_review_cites_whatever_was_recorded() -> None:
    run = _replace_child(_run(), 0, status=403)
    assert decide(run).evidence_call_ids == (
        CALL, *(child["transaction_id"] for child in run.children))
    assert decide(_run(replay=None, children=())).evidence_call_ids == ()


def test_decision_text_holds_no_response_body() -> None:
    marker = "SECRET-BODY-TEXT"
    run = _run("reflection", signal=True)
    kids = tuple(
        record(c["transaction_id"], c["request"]["query"][0]["value"],
               body=c["response"]["body"]["text"] + marker)
        for c in run.children
    )
    for candidate in (replace(run, children=kids),
                      replace(_run(), replay=replay(body=marker))):
        decision = decide(candidate)
        text = " ".join((decision.rationale, *decision.limitations,
                         *decision.missing_evidence, *decision.next_checks))
        assert marker not in text


# --------------------------------------------------------------------------- rows 15a and 15b
#
# Review finding P1-1: after the baseline replay succeeded, an oracle request answered with
# 401, 407, 5xx or a redirect the baseline does not make was read as a clean negative, and a
# host-attested PASS was published without the application ever handling the input. Expected
# values are design 6.2 rows 15a and 15b. Each REVIEW has the PASS of the same run beside it.


def _answer(run: OracleRun, *, only: str | None = None, first: bool = False, **kwargs) -> OracleRun:
    """The run with its child responses replaced: all, those of one input value, or the first."""
    for index, child in enumerate(run.children):
        value = next(q["value"] for q in child["request"]["query"] if q["name"] == PARAM)
        if only is None or value == only:
            run = _replace_child(run, index, **kwargs)
            if first:
                break
    return run


STATUS_CHANGES = {
    "401": {"status": 401, "body": "login required"},
    "407": {"status": 407, "body": "proxy authentication required"},
    "500": {"status": 500, "body": "internal error"},
    "599": {"status": 599, "body": ""},
    "302_login": {"status": 302, "body": "", "location": "/login?next=%2Fsearch"},
    "303_login": {"status": 303, "body": "", "location": "https://shop.example/login"},
}


@pytest.mark.parametrize("case", sorted(STATUS_CHANGES))
@pytest.mark.parametrize("kind", PASSING)
def test_row_15a_changed_status_is_never_a_pass(kind: str, case: str) -> None:
    clean = _run(kind)
    assert _outcome(clean) == ("PASS", "NO_ORACLE_SIGNAL_IN_SCOPE")  # same status: scoped PASS
    changed = _answer(clean, **STATUS_CHANGES[case])
    decision = decide(changed)
    assert (decision.verdict.value, decision.reason_code, decision.review_class) == (
        "REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED", "NOT_OBSERVABLE")
    assert str(STATUS_CHANGES[case]["status"]) in decision.rationale
    assert decision.missing_evidence and decision.next_checks
    # Everything recorded is still cited, so a reviewer can open the changed responses.
    assert decision.evidence_call_ids == (
        CALL, *(child["transaction_id"] for child in changed.children))
    # One changed response among otherwise clean ones is enough.
    assert _outcome(_answer(clean, first=True, **STATUS_CHANGES[case]))[0] == "REVIEW"


def test_row_15a_also_names_the_sqli_negative_that_was_not_observed() -> None:
    clean = _run("sqli")
    assert _outcome(clean) == ("REVIEW", "UNVERIFIED_CANDIDATE:ORACLE_NO_SIGNAL")
    assert _outcome(_answer(clean, **STATUS_CHANGES["401"])) == (
        "REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")


def test_row_15_ssti_control_must_answer_like_the_baseline() -> None:
    spec = ORACLE_KINDS["ssti"]
    polyglot, control = spec.expected_values
    clean = _run("ssti")
    assert _outcome(clean) == ("PASS", "NO_ORACLE_SIGNAL_IN_SCOPE")
    # 15a: a control answered differently (here 404) says the endpoint changed, not the input.
    assert _outcome(_answer(clean, only=control, status=404, body="not found")) == (
        "REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")
    # 15b: only the template input fails. That can be an error-based signal: a candidate.
    attack_only = decide(_answer(clean, only=polyglot, status=500, body="template error"))
    assert (attack_only.verdict.value, attack_only.reason_code, attack_only.review_class) == (
        "REVIEW", "UNVERIFIED_CANDIDATE:ORACLE_ERROR_RESPONSE", "UNVERIFIED_CANDIDATE")
    assert "500" in attack_only.rationale and attack_only.next_checks
    assert _outcome(_answer(clean, only=polyglot, first=True, status=500, body="")) == (
        "REVIEW", "UNVERIFIED_CANDIDATE:ORACLE_ERROR_RESPONSE")
    # Not a candidate when the control fails too, or when authentication was lost as well.
    both = _answer(clean, status=500, body="internal error")
    assert _outcome(both) == ("REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")
    mixed = _answer(_answer(clean, only=polyglot, status=500, body=""),
                    only=control, first=True, status=401, body="")
    assert _outcome(mixed) == ("REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")
    # A kind without control requests has no candidate reading of a server error.
    assert _outcome(_answer(_run("reflection"), status=500, body="")) == (
        "REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")


def test_row_15a_redirect_is_compared_with_the_baseline() -> None:
    """A redirect is a change only when the baseline does not redirect."""
    spec = ORACLE_KINDS["open_redirect"]
    home = {"status": 302, "body": "", "location": "/home"}
    redirecting = replace(
        _run("open_redirect"), baseline=baseline(302), replay=replay(**home))
    # An endpoint that always redirects, and sends the canary value to its own page: PASS.
    assert _outcome(_answer(redirecting, **home)) == ("PASS", "NO_ORACLE_SIGNAL_IN_SCOPE")
    # The same answers after a baseline that returned 200 are not the application's handling.
    assert _outcome(_answer(_run("open_redirect"), **home)) == (
        "REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")
    # Lost authentication is a change whatever the baseline status is.
    assert _outcome(_answer(redirecting, status=401, body="")) == (
        "REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")
    # Rows 9 and 15 come first: a recorded canary redirect is a FAIL or a mismatch, not 15a.
    assert _outcome(_run("open_redirect", signal=True)) == ("FAIL", "ORACLE_VERIFIED")
    seen_by_host_only = replace(
        _run("open_redirect", signal=True),
        runner=RunnerReport(receipt=receipt("candidate", 0, N), return_code=0),
        children=children(spec, N, signal=True),
    )
    assert _outcome(seen_by_host_only) == (
        "REVIEW", "UNVERIFIED_CANDIDATE:ORACLE_EVIDENCE_MISMATCH")


@pytest.mark.parametrize("status", [400, 404])
@pytest.mark.parametrize("kind", ["reflection", "open_redirect"])
def test_400_and_404_are_the_applications_own_answer_to_the_input(kind: str, status: int) -> None:
    """Design 6.3: input validation or "not found" for the attack value is an observed answer.
    The PASS says so, and it stays as narrow as its limitations."""
    decision = decide(_answer(_run(kind), status=status, body="rejected"))
    assert (decision.verdict.value, decision.reason_code) == ("PASS", "NO_ORACLE_SIGNAL_IN_SCOPE")
    assert f"answered with {status}" in decision.rationale
    assert len(decision.limitations) == 2
    # The unchanged run does not carry the note.
    assert "answered with" not in decide(_run(kind)).rationale.split("Host records")[0].split(
        "neither the oracle")[1]


def test_ssti_400_is_a_pass_only_while_the_control_still_answers_like_the_baseline() -> None:
    polyglot, _ = ORACLE_KINDS["ssti"].expected_values
    clean = _run("ssti")
    assert _outcome(_answer(clean, only=polyglot, status=400, body="rejected")) == (
        "PASS", "NO_ORACLE_SIGNAL_IN_SCOPE")
    assert _outcome(_answer(clean, status=400, body="rejected")) == (
        "REVIEW", "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")



# --------------------------------------------------------------------------- row 12 controls


def _all_refused(run: OracleRun, status: int, body: str) -> OracleRun:
    for index in range(len(run.children)):
        run = _replace_child(run, index, status=status, body=body, content_type="")
    return run


def _control(status: int = 403, body: str = "", **kwargs) -> dict:
    return record(f"{CALL}.control", "ptaictlZ9173", status=status, body=body,
                  content_type="", **kwargs)


@pytest.mark.parametrize("status", [403, 406])
@pytest.mark.parametrize("kind", KINDS)
def test_row_12a_refusal_shared_by_a_benign_control_is_input_rejection(
    kind: str, status: int
) -> None:
    run = replace(_all_refused(_run(kind), status, ""), control=_control(status))
    decision = decide(run)
    assert (decision.verdict, decision.reason_code, decision.review_class) == (
        Verdict.REVIEW, "NOT_OBSERVABLE:INPUT_REJECTED", "NOT_OBSERVABLE")
    # Neutral: the same refusal for both does not say who refused or why.
    assert "does not tell the attack input from a benign one" in decision.rationale
    assert "ban" in decision.rationale and "not a WAF block" not in decision.rationale
    assert any("again" in step for step in decision.next_checks)
    assert decision.evidence_call_ids[-1] == f"{CALL}.control"
    assert decision.missing_evidence and decision.next_checks
    # Paired: the control was accepted, so only the attack was refused.
    accepted = replace(run, control=_control(200, "<html>results</html>"))
    assert _outcome(accepted) == ("REVIEW", "BLOCKED_BY_WAF:ATTACK_BLOCKED")


@pytest.mark.parametrize("kind", KINDS)
def test_row_12b_without_a_matching_control_the_refusal_stays_a_block(kind: str) -> None:
    refused = _all_refused(_run(kind), 403, "")
    blocked = ("REVIEW", "BLOCKED_BY_WAF:ATTACK_BLOCKED")
    if kind != "ssti":  # the ssti kind sends its own controls, refused here too
        assert _outcome(refused) == blocked
    # A control refused with another body or another status: the ssti kind's own controls
    # still match its refused attacks, a host control alone does not.
    for control in (_control(403, "denied"), _control(406)):
        expected = (
            ("REVIEW", "NOT_OBSERVABLE:INPUT_REJECTED") if kind == "ssti" else blocked
        )
        assert _outcome(replace(refused, control=control)) == expected
    # A control that was not fully read never matches, for any kind.
    for control in (
        _control(403, truncated=True),
        _control(403, responded=False, error="ReadTimeout", timeout=True),
    ):
        assert _outcome(replace(refused, control=control)) == blocked


@pytest.mark.parametrize("kind", KINDS)
def test_row_12b_a_waf_body_or_a_429_is_never_input_rejection(kind: str) -> None:
    waf = '{"code":"WAF_BLOCKED","message":"blocked by security policy"}'
    for status, body in ((403, waf), (403, "Blocked by ModSecurity"), (429, "")):
        run = replace(_all_refused(_run(kind), status, body), control=_control(status, body))
        assert _outcome(run) == ("REVIEW", "BLOCKED_BY_WAF:ATTACK_BLOCKED")
    # One attack request with a WAF page among input rejections is still a block.
    mixed = _replace_child(
        replace(_all_refused(_run(kind), 403, ""), control=_control()), 0, status=403, body=waf)
    assert _outcome(mixed) == ("REVIEW", "BLOCKED_BY_WAF:ATTACK_BLOCKED")


def test_row_12a_ssti_uses_its_own_control_requests() -> None:
    run = _all_refused(_run("ssti"), 403, "")
    assert run.control is None
    assert _outcome(run) == ("REVIEW", "NOT_OBSERVABLE:INPUT_REJECTED")


def test_row_12a_comes_after_a_recorded_signal() -> None:
    run = replace(_run("ssti", signal=True), control=_control())
    run = _replace_child(run, -1, status=403, body="")
    assert _outcome(run) == ("FAIL", "ORACLE_VERIFIED")


@pytest.mark.parametrize("kind", KINDS)
def test_row_12a_truncated_refusal_never_matches_the_control(kind: str) -> None:
    run = replace(_all_refused(_run(kind), 403, ""), control=_control())
    assert _outcome(run) == ("REVIEW", "NOT_OBSERVABLE:INPUT_REJECTED")
    cut = _replace_child(run, 0, status=403, body="", content_type="", truncated=True)
    assert _outcome(cut) == ("REVIEW", "BLOCKED_BY_WAF:ATTACK_BLOCKED")
