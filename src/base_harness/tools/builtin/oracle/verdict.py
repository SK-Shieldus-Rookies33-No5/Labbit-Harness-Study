"""The verdict of one machine oracle call, decided from the host's own records.

`ptai` never says "safe": a receipt is `verified` or `candidate`, and `candidate` covers "not
vulnerable", a TLS failure, a scope refusal and a WAF block alike. So a FAIL needs the receipt
and the same signal seen again in the recorded exchanges, a PASS is the host's own conclusion
under narrow conditions, and every other outcome is a REVIEW that says which of three things
happened. `decide` is a pure function of its input; it reads no network and no file.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from base_harness.types import Verdict

from .catalog import (
    BLOCK_STATUSES,
    GATEWAY_FAILURE_STATUSES,
    OracleKindSpec,
    Record,
    WitnessResult,
    is_observed,
    response_status,
    transaction_id,
)

if TYPE_CHECKING:
    from .baseline import BaselineRequest

# REVIEW classes. A REVIEW reason code is "<class>:<detail>", so a report can group by class.
NOT_OBSERVABLE = "NOT_OBSERVABLE"
BLOCKED_BY_WAF = "BLOCKED_BY_WAF"
UNVERIFIED_CANDIDATE = "UNVERIFIED_CANDIDATE"
REVIEW_CLASSES: tuple[str, ...] = (NOT_OBSERVABLE, BLOCKED_BY_WAF, UNVERIFIED_CANDIDATE)

# Detail codes (recorded strings).
ORACLE_VERIFIED = "ORACLE_VERIFIED"
NO_ORACLE_SIGNAL_IN_SCOPE = "NO_ORACLE_SIGNAL_IN_SCOPE"
BASELINE_NOT_REPLAYABLE = "BASELINE_NOT_REPLAYABLE"
BASELINE_UNREACHABLE = "BASELINE_UNREACHABLE"
BASELINE_BLOCKED = "BASELINE_BLOCKED"
BASELINE_NOT_REPRODUCED = "BASELINE_NOT_REPRODUCED"
ORACLE_TIMEOUT = "ORACLE_TIMEOUT"
ORACLE_EXECUTION_FAILED = "ORACLE_EXECUTION_FAILED"
ORACLE_OUTPUT_INVALID = "ORACLE_OUTPUT_INVALID"
ORACLE_ARTIFACT_WRITE_FAILED = "ORACLE_ARTIFACT_WRITE_FAILED"
ORACLE_SCOPE_VIOLATION_BLOCKED = "ORACLE_SCOPE_VIOLATION_BLOCKED"
ORACLE_REQUEST_BUDGET_EXCEEDED = "ORACLE_REQUEST_BUDGET_EXCEEDED"
ORACLE_EVIDENCE_MISMATCH = "ORACLE_EVIDENCE_MISMATCH"
ORACLE_NOT_REPRODUCIBLE = "ORACLE_NOT_REPRODUCIBLE"
ATTACK_BLOCKED = "ATTACK_BLOCKED"
RESPONSE_NOT_OBSERVED = "RESPONSE_NOT_OBSERVED"
ORACLE_REQUESTS_MISSING = "ORACLE_REQUESTS_MISSING"
ORACLE_NO_SIGNAL = "ORACLE_NO_SIGNAL"

LIMITATION_FIXED_PAYLOADS = (
    "기계 오라클 판정: 기록된 요청 1건의 파라미터 1개에 고정 페이로드를 보낸 결과입니다. "
    "200으로 응답하는 차단 페이지는 구분하지 못합니다."
)


@dataclass(frozen=True, slots=True)
class GatewayCounters:
    """What the gateway did for one call. Refused requests never reached the target."""

    admitted: int = 0
    denied: int = 0
    budget_exceeded: bool = False
    scope_violation: str = ""  # the first refusal reason, "" when none
    upstream_errors: int = 0


@dataclass(frozen=True, slots=True)
class RunnerReport:
    """What the child process returned, after the host validated it.

    `receipt` is the validated receipt of an `ok` result, otherwise None. `error` is "" or one
    of ORACLE_EXECUTION_FAILED and ORACLE_OUTPUT_INVALID."""

    receipt: Mapping[str, Any] | None = None
    error: str = ""
    timed_out: bool = False
    return_code: int | None = None


@dataclass(frozen=True, slots=True)
class OracleRun:
    """Everything one oracle call left behind, as host records."""

    spec: OracleKindSpec
    n: int
    target_param: str
    baseline: BaselineRequest
    baseline_replayable: bool = True
    replay: Record | None = None  # the host's replay of the baseline (transaction = call ID)
    children: tuple[Record, ...] = ()  # the child's requests, in arrival order
    counters: GatewayCounters = GatewayCounters()
    runner: RunnerReport | None = None  # None: no child process was started


@dataclass(frozen=True, slots=True)
class OracleDecision:
    verdict: Verdict
    reason_code: str  # "<review class>:<detail>" for REVIEW, the detail code otherwise
    review_class: str  # "", NOT_OBSERVABLE, BLOCKED_BY_WAF or UNVERIFIED_CANDIDATE
    evidence_call_ids: tuple[str, ...]
    rationale: str
    limitations: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    next_checks: tuple[str, ...]


def _receipt_counts(receipt: Mapping[str, Any] | None) -> tuple[str, int, int]:
    """(verdict, successes, attempts) of a receipt; an unreadable count is -1."""
    if not isinstance(receipt, Mapping):
        return "", -1, -1
    replay = receipt.get("replay")
    replay = replay if isinstance(replay, Mapping) else {}
    successes, attempts = replay.get("successes"), replay.get("attempts")
    return (
        str(receipt.get("verdict", "")),
        successes if type(successes) is int else -1,
        attempts if type(attempts) is int else -1,
    )


def decide(run: OracleRun) -> OracleDecision:
    """The first matching row of the verdict table (design 6.2), top to bottom."""
    spec, n = run.spec, run.n
    replay_id = transaction_id(run.replay) if isinstance(run.replay, Mapping) else ""
    recorded = tuple(
        call_id
        for call_id in ((replay_id,) if replay_id else ())
        + tuple(transaction_id(child) for child in run.children)
        if call_id
    )
    scope = (spec.limitation_for(run.target_param, n), LIMITATION_FIXED_PAYLOADS)
    counts = (
        f"Host records: baseline replay {'recorded' if replay_id else 'not sent'}, "
        f"{len(run.children)} oracle request(s) recorded, {run.counters.denied} refused by "
        "the gateway."
    )

    def review(cls: str, code: str, why: str, missing: str, *next_checks: str) -> OracleDecision:
        return OracleDecision(
            verdict=Verdict.REVIEW,
            reason_code=f"{cls}:{code}",
            review_class=cls,
            evidence_call_ids=recorded,
            rationale=f"{why} {counts}",
            limitations=scope,
            missing_evidence=(missing,),
            next_checks=tuple(next_checks),
        )

    # 1. The baseline cannot be rebuilt: a value the host would have to send is masked.
    if not run.baseline_replayable:
        return review(
            UNVERIFIED_CANDIDATE, BASELINE_NOT_REPLAYABLE,
            "A query value of the recorded baseline is masked, so the host cannot replay it.",
            "A baseline request recorded by this worker with every query value readable.",
            "Send the normal request again with http_request in this worker and use that call.",
        )
    # 2. The baseline replay did not get a response.
    replay = run.replay
    if (
        not isinstance(replay, Mapping)
        or response_status(replay) == 0
        or not isinstance(replay.get("execution"), Mapping)
        or replay["execution"].get("error") is not None
        or replay["execution"].get("timeout") is not False
    ):
        return review(
            NOT_OBSERVABLE, BASELINE_UNREACHABLE,
            "The host's replay of the baseline request got no response.",
            "A response to the replayed baseline request.",
        )
    status = response_status(replay)
    # 3. The baseline replay itself was refused.
    if status in BLOCK_STATUSES:
        return review(
            BLOCKED_BY_WAF, BASELINE_BLOCKED,
            f"The host's replay of the baseline request was answered with {status}.",
            "A baseline replay that is not refused (403, 406 or 429).",
        )
    # 4. The target no longer answers the baseline as it was recorded.
    if status != run.baseline.status:
        return review(
            NOT_OBSERVABLE, BASELINE_NOT_REPRODUCED,
            f"The baseline was recorded with status {run.baseline.status} but its replay "
            f"returned {status}.",
            "A baseline replay with the recorded status (the session may have expired).",
        )
    runner = run.runner
    # 5. The child ran out of time.
    if runner is not None and runner.timed_out:
        return review(
            NOT_OBSERVABLE, ORACLE_TIMEOUT,
            "The oracle process exceeded its time limit and was stopped.",
            "A complete oracle run within the time limit.",
        )
    # 6. The child failed, or its output is not a valid result.
    if runner is None or runner.error or runner.receipt is None:
        code = (
            ORACLE_OUTPUT_INVALID
            if runner is not None and runner.error == ORACLE_OUTPUT_INVALID
            else ORACLE_EXECUTION_FAILED
        )
        return review(
            NOT_OBSERVABLE, code,
            "The oracle process did not return a valid result"
            + (f" (exit status {runner.return_code})." if runner is not None else "."),
            "A valid oracle result for this call.",
        )
    # 7. / 8. The gateway refused a request or the request budget ran out.
    if run.counters.scope_violation:
        return review(
            NOT_OBSERVABLE, ORACLE_SCOPE_VIOLATION_BLOCKED,
            "The gateway refused an oracle request outside the baseline request: "
            f"{run.counters.scope_violation}.",
            "An oracle run confined to the baseline method, path and parameter.",
        )
    if run.counters.budget_exceeded:
        return review(
            NOT_OBSERVABLE, ORACLE_REQUEST_BUDGET_EXCEEDED,
            "The oracle reached the request budget of this call before it finished.",
            "A complete oracle run within the request budget.",
        )

    verdict, successes, attempts = _receipt_counts(runner.receipt)
    witness: WitnessResult = spec.witness(run.children, replay, run.target_param, n)
    said = (
        f"Receipt: {verdict or 'unreadable'} {successes}/{attempts} (N={n}). Host re-check: "
        f"{witness.detail}."
    )
    # 9. Verified N of N, and the host sees the signal N times in its own records.
    if verdict == "verified":
        if successes == attempts == n and witness.confirmations >= n:
            return OracleDecision(
                verdict=Verdict.FAIL,
                reason_code=ORACLE_VERIFIED,
                review_class="",
                evidence_call_ids=(replay_id, *witness.evidence_call_ids),
                rationale=f"{said} {counts}",
                limitations=scope,
                missing_evidence=(),
                next_checks=(),
            )
        # 10. A verified receipt the records do not bear out (also a forged or foreign one).
        return review(
            UNVERIFIED_CANDIDATE, ORACLE_EVIDENCE_MISMATCH,
            f"{said} The receipt claims a verified signal that the recorded exchanges do not "
            f"show {n} time(s).",
            "The oracle's signal in the host's own recorded exchanges, N of N.",
        )
    # 11. The signal appeared in some attempts only.
    if successes > 0:
        return review(
            UNVERIFIED_CANDIDATE, ORACLE_NOT_REPRODUCIBLE,
            f"{said} The signal was not stable across the attempts.",
            "A signal that repeats in every attempt.",
            "Repeat the oracle call once; an unstable signal may come from changing content.",
        )
    # 12. An oracle request was refused while the baseline was not.
    blocked = sorted({
        response_status(child) for child in run.children
        if response_status(child) in BLOCK_STATUSES
    })
    if blocked:
        return review(
            BLOCKED_BY_WAF, ATTACK_BLOCKED,
            f"{said} Oracle requests were answered with {', '.join(map(str, blocked))} while "
            "the baseline replay was not.",
            "Oracle requests that reach the application without being refused.",
        )
    # 13. An oracle request has no complete response of the target.
    if run.counters.upstream_errors or any(
        not is_observed(child) or response_status(child) in GATEWAY_FAILURE_STATUSES
        for child in run.children
    ):
        return review(
            NOT_OBSERVABLE, RESPONSE_NOT_OBSERVED,
            f"{said} At least one oracle request has no complete response (no response, "
            "timeout, 502/503/504 or a truncated body).",
            "A complete response to every oracle request.",
        )
    # 14. Fewer requests were recorded than a run without a signal sends.
    missing = spec.missing_values(run.children, run.target_param, n)
    if len(run.children) < spec.max_requests(n) or missing:
        return review(
            NOT_OBSERVABLE, ORACLE_REQUESTS_MISSING,
            f"{said} A run without a signal sends {spec.max_requests(n)} request(s); "
            f"{len(missing)} expected input(s) were recorded fewer than {n} time(s).",
            "Every expected attack and control request in the host's records.",
        )
    # 15. The oracle saw nothing but the host does.
    if witness.confirmations >= 1:
        return review(
            UNVERIFIED_CANDIDATE, ORACLE_EVIDENCE_MISMATCH,
            f"{said} The recorded exchanges show the signal although the oracle reported none.",
            "Agreement between the oracle's receipt and the recorded exchanges.",
        )
    # 16. / 17. A clean negative: the host's own, narrow conclusion.
    if spec.negative == "scoped_pass":
        return OracleDecision(
            verdict=Verdict.PASS,
            reason_code=NO_ORACLE_SIGNAL_IN_SCOPE,
            review_class="",
            evidence_call_ids=recorded,
            rationale=(
                f"{said} The baseline still answers with status {status}, every expected "
                "attack and control request was answered without a refusal or error, and "
                f"neither the oracle nor the host saw the signal. {counts}"
            ),
            limitations=scope,
            missing_evidence=(),
            next_checks=(),
        )
    return review(
        UNVERIFIED_CANDIDATE, ORACLE_NO_SIGNAL,
        f"{said} No signal was seen, but this oracle's fixed inputs are too narrow to state "
        "that the parameter is not injectable.",
        "A scan that covers more injection contexts and techniques.",
        "Run the sqli_proof profile's SQL injection scan on this request and parameter.",
    )
