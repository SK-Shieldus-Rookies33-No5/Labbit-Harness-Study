"""Explicit worker retry requests and their bounded queue (ENH-01).

A worker that stops with REVIEW records one of two different outcomes: a terminal blocker (a
missing capability, a WAF block) or work that a changed precondition would finish (an exhausted
budget, the wrong profile, an expired session, a missing precondition). The second kind is
declared on the finding itself (`types.RetryRequestFinding`: `retry_requested`,
`retry_reason`, `retry_hint`) and answered
by an intent that names the earlier one in `retry_of`.

This module is the single owner of that contract and is pure: every function reads the run's
recorded decisions and worker summaries and returns values. Nothing here trusts model text:
metadata that does not validate is not a retry request, and a hint keeps closed-grammar tokens
and bounded integers only, so it cannot carry a secret or free text into planner input.

Who uses it:
- `tools/builtin/common/findings.py` validates what a worker reports (`retry_metadata_problem`).
- `planner/iterative.py` rejects a decision whose `retry_of` breaks a rule (`check_retries`)
  and hands the ledger to the lineage payload builder.
- `planner/lineage_payload.py` projects the active requests (`retry_request_rows`).
- `engine/runtime.py` enforces the same rules on every planner (`without_rejected_retries`).

The pre-Judge final REVIEW sweep (ENH-02) is the last section: which open requests are still
worth one more round when the planner declares the run complete (`sweep_candidates`,
`resolvable`). The engine owns the phase itself; a sweep retry is an ordinary `retry_of` intent,
so the caps above count it with no second ledger.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence, Set
from dataclasses import dataclass, field, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from base_harness.intent_context import INTENT_ID, LineageRoundInput, Visibility
from base_harness.types import (
    MAX_FINAL_REVIEW_SWEEP_ROUNDS,
    Finding,
    IncompleteWork,
    IntentExecutionSummary,
    IntentTask,
    PlannerDecision,
    RetryRequestFinding,
    Verdict,
)


class RetryReason(StrEnum):
    """Why a changed precondition would finish the work. The strings are a logged contract."""

    BUDGET_EXHAUSTED = "budget_exhausted"
    WRONG_PROFILE = "wrong_profile"
    AUTH_EXPIRED = "auth_expired"
    PRECONDITION_MISSING = "precondition_missing"


class RetryState(StrEnum):
    ACTIVE = "active"                  # shown to the planner; a retry is still allowed
    RETRIED = "retried"                # a later intent ran with retry_of naming the source
    RESOLVED = "resolved"              # a later worker recorded PASS or FAIL for the same key
    CAP_EXHAUSTED = "cap_exhausted"    # terminal REVIEW: no retry budget is left for the key


class RetryRejection(StrEnum):
    """Why an intent's `retry_of` is refused. The strings are a logged contract."""

    SOURCE_UNKNOWN = "retry_source_unknown"      # not an executed intent of an earlier round
    NOT_REQUESTED = "retry_not_requested"        # the source recorded no retry request
    NOT_ACTIVE = "retry_not_active"              # already retried or resolved
    CAP_EXHAUSTED = "retry_cap_exhausted"
    DUPLICATE = "retry_duplicate"                # a second intent of the batch names the source
    TARGET_CHANGED = "retry_target_changed"      # a retry keeps the target of its source
    UNCHANGED = "retry_unchanged"                # the precondition the reason names is the same
    # No retry_of, but the same work order (work_identity) as an attempt on a key with an open
    # request: a repeat must be linked so the caps count it (Astra 6.2 BLOCK 1).
    UNLINKED = "retry_unlinked"
    # No retry_of, the same work order as an attempt on a key whose requests were retried
    # without a new request or ran out of retries: the REVIEW is final (re-review edge 3).
    WORK_CLOSED = "retry_work_closed"
    # No retry_of during the final REVIEW sweep (ENH-02): the phase accepts retries only.
    SWEEP_RETRIES_ONLY = "retry_sweep_only"
    # The intent's depends_on names, directly or through another dependent, an intent of the
    # same round the engine refused for a retry rule: it could never start, so it is skipped
    # with its prerequisite and the permission gate never grants it (ENH-02 review BLOCK 1).
    DEPENDENCY_REFUSED = "retry_dependency_refused"


RETRY_REASONS: tuple[str, ...] = tuple(item.value for item in RetryReason)
RETRY_HINT_KEYS: tuple[str, ...] = (
    "recommended_profile", "min_tool_calls", "min_steps", "precondition",
)
MAX_RETRY_HINT_STEPS = 200
MAX_RETRY_HINT_TOOL_CALLS = 1000
MAX_RETRY_REQUESTS = 16
OTHER_CHECK = "other"

_PROFILE_PATTERN = r"[A-Za-z0-9_-]{1,64}"
_PRECONDITION_PATTERN = r"[A-Za-z0-9_.:-]{1,64}"
_PROFILE = re.compile(_PROFILE_PATTERN + r"\Z")
_PRECONDITION = re.compile(_PRECONDITION_PATTERN + r"\Z")
_CHECK = re.compile(r"[a-z0-9_-]{1,48}\Z")
_HINT_INT_CAPS = {"min_tool_calls": MAX_RETRY_HINT_TOOL_CALLS, "min_steps": MAX_RETRY_HINT_STEPS}
_HINT_TOKENS = {"recommended_profile": _PROFILE, "precondition": _PRECONDITION}

# What each rejection asks the planner to do. Fixed host text: it never echoes a model value.
RETRY_REJECTION_HINTS: Mapping[RetryRejection, str] = MappingProxyType({
    RetryRejection.SOURCE_UNKNOWN: (
        "retry_of names one source_intent_id listed in lineage_unresolved.retry_requests"
    ),
    RetryRejection.NOT_REQUESTED: (
        "retry_of names one source_intent_id listed in lineage_unresolved.retry_requests"
    ),
    RetryRejection.NOT_ACTIVE: "that request was already retried or resolved; drop retry_of",
    RetryRejection.CAP_EXHAUSTED: (
        "the retry budget of that target and check is spent; keep its REVIEW as final"
    ),
    RetryRejection.DUPLICATE: "one request is answered by one intent",
    RetryRejection.TARGET_CHANGED: (
        "a retry keeps the target of its source; a different target is a new intent"
        " without retry_of"
    ),
    RetryRejection.UNCHANGED: (
        "change what retry_reason names: budget_exhausted needs a larger max_tool_calls or"
        " max_steps than the source had and at least the retry_hint min_tool_calls / min_steps"
        " the request lists (up to the per-intent maximum), wrong_profile a different"
        " profile_id, auth_expired"
        " and precondition_missing a new depends_on, prior_intent_refs, discovery_ids or"
        " candidate (removing one is not a change), all as the worker will receive them"
        " after the round's budget fit"
    ),
    RetryRejection.UNLINKED: (
        "this intent repeats the work order (target, profile_id, intent, task, instructions"
        " and selectors) of a listed retry request's attempt: set retry_of to its"
        " source_intent_id"
    ),
    RetryRejection.WORK_CLOSED: (
        "this intent repeats the work order of an attempt whose retry request was already"
        " retried or ran out of retries; keep its REVIEW as final"
    ),
    RetryRejection.SWEEP_RETRIES_ONLY: (
        "lineage_unresolved.final_review_sweep is active: every intent of this round sets"
        " retry_of to a listed source_intent_id; declare complete when no listed request is"
        " worth a retry"
    ),
    RetryRejection.DEPENDENCY_REFUSED: (
        "this intent depends_on an intent of the same round that a retry_of rule refused;"
        " propose it again only with prerequisites the round accepts"
    ),
})

RETRY_HINT_SCHEMA: Mapping[str, Any] = MappingProxyType({
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "recommended_profile": {"type": "string", "pattern": f"^{_PROFILE_PATTERN}$"},
        "min_tool_calls": {
            "type": "integer", "minimum": 1, "maximum": MAX_RETRY_HINT_TOOL_CALLS,
        },
        "min_steps": {"type": "integer", "minimum": 1, "maximum": MAX_RETRY_HINT_STEPS},
        "precondition": {"type": "string", "pattern": f"^{_PRECONDITION_PATTERN}$"},
    },
})


# --------------------------------------------------------------------------- worker metadata


def retry_hint_problem(hint: object) -> str:
    """Why `hint` is not a valid retry hint; "" when it is (None is valid)."""
    if hint is None:
        return ""
    if not isinstance(hint, Mapping):
        return "retry_hint must be an object"
    unknown = [key for key in hint if key not in RETRY_HINT_KEYS]
    if unknown:
        return "retry_hint accepts only: " + ", ".join(RETRY_HINT_KEYS)
    for key, cap in _HINT_INT_CAPS.items():
        if key in hint and (type(hint[key]) is not int or not 1 <= hint[key] <= cap):
            return f"retry_hint.{key} must be an integer in 1..{cap}"
    for key, pattern in _HINT_TOKENS.items():
        if key in hint and (type(hint[key]) is not str or not pattern.match(hint[key])):
            return (
                f"retry_hint.{key} must be a short identifier of letters, digits and"
                " _ . : - (no spaces, no values copied from a response)"
                if key == "precondition"
                else f"retry_hint.{key} must be a worker profile ID"
            )
    return ""


def normalize_retry_hint(hint: object) -> dict[str, Any] | None:
    """The hint in the fixed key order, or None when it is absent, empty or invalid."""
    if not isinstance(hint, Mapping) or not hint or retry_hint_problem(hint):
        return None
    return {key: hint[key] for key in RETRY_HINT_KEYS if key in hint}


def retry_metadata_problem(
    *, verdict: object, retry_requested: object, retry_reason: object, retry_hint: object,
) -> str:
    """Why the retry metadata of one reported finding is refused; "" when it is acceptable."""
    if type(retry_requested) is not bool:
        return "retry_requested must be true or false"
    if not retry_requested:
        if retry_reason is not None or retry_hint is not None:
            return "retry_reason and retry_hint need retry_requested=true"
        return ""
    if verdict != Verdict.REVIEW.value:
        return "retry_requested is only valid with verdict REVIEW"
    if type(retry_reason) is not str or retry_reason not in RETRY_REASONS:
        return "retry_requested=true needs retry_reason, one of: " + ", ".join(RETRY_REASONS)
    return retry_hint_problem(retry_hint)


def masked_retry_hint(finding: Finding, mask: Callable[[str], str]) -> Finding:
    """`finding` with every retry-hint value that `mask` would change dropped (BLOCK 5).

    A hint value matches a closed identifier grammar, so a masked value cannot be kept in
    place: a hint value that is a known secret is removed, and an emptied hint becomes None.
    Any other finding is returned as it is."""
    if not isinstance(finding, RetryRequestFinding) or not finding.retry_hint:
        return finding
    kept = {
        key: value for key, value in finding.retry_hint.items()
        if type(value) is not str or mask(value) == value
    }
    if len(kept) == len(finding.retry_hint):
        return finding
    return replace(finding, retry_hint=kept or None)


PRIVATE_RETRY_FIELDS: tuple[str, ...] = ("retry_requested", "retry_reason", "retry_hint")


# --------------------------------------------------------------------------- ledger


# Host work identity of an intent: see `work_identity`.
WorkIdentity = tuple[Any, ...]
# Intent ID -> finding index -> assessed verdict, from the host's assessed outcome facts.
AssessedVerdicts = Mapping[str, Mapping[int, str]]
# The IncompleteWork reason of a dispatched worker that raised (engine/runtime.py).
WORKER_ERROR = "worker_error"


def _normal_target(target: object) -> str:
    """A target as the host compares work: scheme and host lower-cased, no fragment and no
    trailing slash, so a reworded URL is still the same work. Every target comparison of this
    module (the cap key, the retry target check, the work identity) uses it."""
    text = target.strip() if isinstance(target, str) else ""
    parts = urlsplit(text)
    if not (parts.scheme and parts.netloc):
        return text
    return urlunsplit((
        parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), parts.query, "",
    ))


def _normal_text(text: object) -> str:
    """Whitespace folded only: case is kept, since a parameter or field name in the work text
    is case-sensitive (`userId` and `userid` are different work)."""
    return " ".join(text.split()) if isinstance(text, str) else ""


def work_identity(task: IntentTask) -> WorkIdentity:
    """The host-owned identity of the work order an intent hands its worker: the normalized
    target, the profile, the work text (intent, task, instructions, whitespace folded,
    case kept) and the host selectors (inputs, XSS / BOLA candidate, XSS chain).

    It is deliberately the whole order, not (target, profile): an intent carries no check
    field and names a parameter only in its text, so anything coarser would refuse
    independent work on the same URL (another parameter, another check; Mythos F1). Two
    intents with one identity tell their workers the same thing, so one is a repeat of the
    other. A reworded repeat is not caught here: it runs, and the ledger charges it by the
    (target, check) key its findings report on (`build_retry_ledger`). IDs, budgets and
    links (`depends_on`, `prior_intent_refs`, `discovery_ids`, `retry_of`) are not part of
    it: changing those is how a linked retry differs from its source."""
    return (
        _normal_target(task.target),
        task.profile_id.strip() if isinstance(task.profile_id, str) else "",
        _normal_text(task.intent), _normal_text(task.task), _normal_text(task.instructions),
        tuple(sorted(item for item in task.inputs if isinstance(item, str))),
        task.candidate_id, task.bola_candidate_id, task.xss_chain,
    )


@dataclass(frozen=True, slots=True)
class RetryRequest:
    """One worker's validated request. `key` is the logical (target, check) the caps count."""

    source_intent_id: str
    round_index: int
    reason: str
    hint: Mapping[str, Any]
    check: str
    target: str
    key: tuple[str, str]


@dataclass(frozen=True, slots=True)
class RetryEntry:
    request: RetryRequest
    state: RetryState
    retried_by: str = ""
    reason_left: int = 0   # retries left for this reason on the key
    target_left: int = 0   # retries left on the key over all reasons


@dataclass(frozen=True, slots=True)
class RetryLedger:
    """Every retry request of the run with its state, in the order the workers finished."""

    entries: tuple[RetryEntry, ...]
    tasks: Mapping[str, IntentTask]
    executed: frozenset[str]
    max_per_reason: int
    max_per_target: int
    # Work identity of every attempt (a requesting source, a retry, a charged repeat) -> the
    # source intent IDs of the requests it attempted. Kept per request, not per key, so a
    # request fences only its own attempts' identities (Astra re-review F2).
    work_sources: Mapping[WorkIdentity, frozenset[str]] = field(
        default_factory=lambda: MappingProxyType({}),
    )
    # Keys whose latest event is a decided (assessed) outcome after their latest request.
    settled_keys: frozenset[tuple[str, str]] = frozenset()
    # The planner's per-intent schema maxima (`LoopLimits`), when the caller knows them. They
    # cap the `retry_hint` floor of a budget retry (`budget_floor`); None leaves the hint
    # uncapped (the floor still applies).
    max_intent_steps: int | None = None
    max_intent_tool_calls: int | None = None

    def active(self) -> tuple[RetryEntry, ...]:
        return tuple(item for item in self.entries if item.state is RetryState.ACTIVE)

    def entry(self, intent_id: str) -> RetryEntry | None:
        return next(
            (item for item in self.entries if item.request.source_intent_id == intent_id), None
        )

    def repeat_rejection(
        self, task: IntentTask, withheld: Set[str] = frozenset(),
    ) -> RetryRejection | None:
        """Why an intent without `retry_of` is refused: it hands its worker the very work order
        of an attempt on a key that is not settled. UNLINKED while the key has an open request
        (answer it with `retry_of`); WORK_CLOSED once the key's requests were retried without
        a new request or ran out of retries (Astra 6.2 re-review, edge case 3).

        Only requests the round discloses count (Mythos F2): a request in `withheld` fences
        nothing, so the planner is never refused for a request it cannot see or name, and a
        visible request on the same key does not fence a withheld request's identity: only the
        identities that attempted a disclosed request are fenced."""
        sources = self.work_sources.get(work_identity(task), frozenset()) - set(withheld)
        keys = {
            entry.request.key for source in sources
            if (entry := self.entry(source)) is not None
            and entry.request.key not in self.settled_keys
        }
        if not keys:
            return None
        states = {
            item.state for item in self.entries
            if item.request.key in keys and item.request.source_intent_id not in withheld
        }
        if RetryState.ACTIVE in states:
            return RetryRejection.UNLINKED
        if states & {RetryState.RETRIED, RetryState.CAP_EXHAUSTED}:
            return RetryRejection.WORK_CLOSED
        return None


def _key(target: object, check: object) -> tuple[str, str]:
    return (
        _normal_target(target),
        check.strip().lower() if isinstance(check, str) else "",
    )


def _own_request(finding: Finding) -> tuple[str, Mapping[str, Any]] | None:
    """(reason, hint) of a finding that validly asks for a retry; None for any other finding."""
    if not isinstance(finding, RetryRequestFinding):
        return None
    if retry_metadata_problem(
        verdict=Verdict(finding.verdict).value, retry_requested=finding.retry_requested,
        retry_reason=finding.retry_reason, retry_hint=finding.retry_hint,
    ) or not finding.retry_requested:
        return None
    assert finding.retry_reason is not None
    return finding.retry_reason, MappingProxyType(normalize_retry_hint(finding.retry_hint) or {})


def assessed_verdicts(round_input: LineageRoundInput | None) -> AssessedVerdicts | None:
    """The host-assessed verdict of every finding the round's snapshot holds an outcome fact
    for, or None for a run without an assurance policy (raw worker verdicts then apply).

    A finding with no fact (omitted, on a tombstone, or of an intent the snapshot has no record
    of) is not a decided outcome: a worker's PASS or FAIL the host did not admit never settles
    a retry request (BLOCK 6, Mythos F3)."""
    if round_input is None or not round_input.assurance_policy_present:
        return None
    return MappingProxyType({
        record.intent_id: MappingProxyType(
            {} if record.redacted
            else {fact.finding_index: fact.verdict for fact in record.outcomes}
        )
        for record in round_input.snapshot.records
    })


def _decided(
    assessed: AssessedVerdicts | None, intent_id: str, index: int, finding: Finding,
) -> bool:
    if assessed is not None:
        verdict = assessed.get(intent_id, {}).get(index, Verdict.REVIEW.value)
    else:
        verdict = Verdict(finding.verdict).value
    return verdict in (Verdict.PASS.value, Verdict.FAIL.value)


def build_retry_ledger(
    decisions: Iterable[PlannerDecision], summaries: Iterable[IntentExecutionSummary], *,
    max_per_reason: int, max_per_target: int, assessed: AssessedVerdicts | None = None,
    incomplete: Iterable[IncompleteWork] = (),
    max_intent_steps: int | None = None, max_intent_tool_calls: int | None = None,
    superseded: Set[tuple[str, int]] = frozenset(),
) -> RetryLedger:
    """The run's retry requests and what became of each.

    Charging (every dispatch, never a schedule):
    - a retry that ran is charged to both caps of its source's key, whatever else settled the
      source meanwhile (a same-round sibling may resolve it first; BLOCK 2);
    - a retry whose worker raised (an `incomplete` entry with reason `worker_error`) is
      charged the same way, but leaves its request open: it produced no answer (edge case 4);
    - an executed intent without `retry_of`, scheduled after a request, whose findings report
      on that request's (target, check) key without deciding it is charged as a repeat of it
      (Mythos F1: the key, not the target and profile, identifies the work; the request stays
      open). One that decides the key settles the request instead and is not charged;
    - a retry that was scheduled but never dispatched spends nothing.

    A retry inherits the logical key of its source, so a chain keeps counting against one key
    even when a worker words the target differently. An intent records at most one request: the
    first finding with valid metadata. A decided (assessed, when `assessed` is given) outcome
    for the same key settles every request that was not retried, including one recorded earlier
    in the same summary (BLOCK 6).

    `superseded` (Iter42) names source finding occurrences as (intent ID, finding index in its
    summary) that a later host-settled result superseded (`supersession`, settled links only;
    see `superseded_sources`). A request recorded from such a finding and not retried is
    RESOLVED: it leaves the planner's open requests and the final sweep. Nothing else reads
    it: charging, caps, `work_sources` and `settled_keys` are those of the same run
    without it.
    """
    tasks: dict[str, IntentTask] = {}
    round_of: dict[str, int] = {}
    for decision in decisions:
        for task in decision.intents:
            tasks[task.id] = task
            round_of[task.id] = decision.round_index
    requests: dict[str, RetryRequest] = {}
    retried_by: dict[str, str] = {}
    resolved: set[str] = set()
    superseded_requests: set[str] = set()
    chain_key: dict[str, tuple[str, str]] = {}
    repeat_key: dict[tuple[str, str], tuple[str, str]] = {}   # this summary's charged keys
    per_reason: dict[tuple[tuple[str, str], str], int] = {}
    per_target: dict[tuple[str, str], int] = {}
    work_sources: dict[WorkIdentity, set[str]] = {}
    last_request: dict[tuple[str, str], int] = {}
    last_decided: dict[tuple[str, str], int] = {}
    executed: list[str] = []

    def charge(request: RetryRequest, task: IntentTask) -> None:
        slot = (request.key, request.reason)
        per_reason[slot] = per_reason.get(slot, 0) + 1
        per_target[request.key] = per_target.get(request.key, 0) + 1
        work_sources.setdefault(work_identity(task), set()).add(request.source_intent_id)

    def matches(request: RetryRequest, key: tuple[str, str]) -> bool:
        return key in (request.key, _key(request.target, request.check))

    for seq, summary in enumerate(summaries):
        intent_id = summary.intent_id
        executed.append(intent_id)
        task = tasks.get(intent_id)
        repeat_key.clear()
        keys = [
            _key(finding.target or summary.target, finding.check) for finding in summary.findings
        ]
        decided_keys = {
            keys[index] for index, finding in enumerate(summary.findings)
            if Verdict(finding.verdict) is not Verdict.REVIEW
            and _decided(assessed, intent_id, index, finding)
        }
        if task is not None and task.retry_of is not None:
            source = task.retry_of
            if source != intent_id and source in requests:
                answered = requests[source]
                retried_by.setdefault(source, intent_id)
                chain_key[intent_id] = answered.key
                charge(answered, task)
        elif task is not None:
            # Every undecided key the summary reports on is charged once, to the latest
            # earlier request of that key (re-review F1: a two-key summary charges both).
            scheduled = round_of.get(intent_id, 0)
            charged: set[tuple[str, str]] = set()
            for key in dict.fromkeys(keys):
                if key in decided_keys:
                    continue
                candidates = [
                    request for request in reversed(requests.values())
                    if request.round_index < scheduled and request.source_intent_id != intent_id
                    and matches(request, key) and request.key not in charged
                    and not any(matches(request, other) for other in decided_keys)
                ]
                # A request whose own logical key is this key wins over a newer retry that
                # inherited another key but reported this one, so the inheriting retry cannot
                # shadow an independent request (Astra re-review: alpha/beta overlap).
                repeated = next(
                    (request for request in candidates if request.key == key),
                    candidates[0] if candidates else None,
                )
                if repeated is not None:
                    charged.add(repeated.key)
                    repeat_key[key] = repeated.key
                    charge(repeated, task)
        own: RetryRequest | None = None
        own_index = -1
        for index, finding in enumerate(summary.findings):
            own_key = keys[index]
            if Verdict(finding.verdict) is not Verdict.REVIEW:
                continue
            parsed = _own_request(finding)
            if parsed is None or own is not None or intent_id in requests:
                continue
            own = RetryRequest(
                source_intent_id=intent_id, round_index=summary.round_index, reason=parsed[0],
                hint=parsed[1], check=finding.check, target=finding.target or summary.target,
                key=chain_key.get(intent_id, repeat_key.get(own_key, own_key)),
            )
            own_index = index
        if own is not None and INTENT_ID.match(intent_id):
            requests[intent_id] = own
            if (intent_id, own_index) in superseded:
                superseded_requests.add(intent_id)
            last_request[own.key] = seq
            if task is not None:
                work_sources.setdefault(work_identity(task), set()).add(intent_id)
        if decided_keys:
            # After the summary's own request is known, so a later result in the same summary
            # settles it as well as every earlier open request of the key.
            for other, request in requests.items():
                if any(matches(request, key) for key in decided_keys):
                    last_decided[request.key] = seq
                    if other not in retried_by:
                        resolved.add(other)
    for work in incomplete:
        task = tasks.get(work.intent_id)
        if work.reason != WORKER_ERROR or task is None or task.retry_of is None:
            continue
        source = requests.get(task.retry_of)
        if source is not None and source.round_index < work.round_index:
            charge(source, task)
    entries: list[RetryEntry] = []
    for intent_id, request in requests.items():
        reason_left = max(0, max_per_reason - per_reason.get((request.key, request.reason), 0))
        target_left = max(0, max_per_target - per_target.get(request.key, 0))
        if intent_id in retried_by:
            state = RetryState.RETRIED
        elif intent_id in resolved or intent_id in superseded_requests:
            state = RetryState.RESOLVED
        elif not reason_left or not target_left:
            state = RetryState.CAP_EXHAUSTED
        else:
            state = RetryState.ACTIVE
        entries.append(RetryEntry(
            request=request, state=state, retried_by=retried_by.get(intent_id, ""),
            reason_left=reason_left, target_left=target_left,
        ))
    return RetryLedger(
        entries=tuple(entries), tasks=MappingProxyType(tasks), executed=frozenset(executed),
        max_per_reason=max_per_reason, max_per_target=max_per_target,
        work_sources=MappingProxyType({
            identity: frozenset(ids) for identity, ids in work_sources.items()
        }),
        settled_keys=frozenset(
            key for key, seq in last_decided.items() if seq >= last_request.get(key, -1)
        ),
        max_intent_steps=max_intent_steps, max_intent_tool_calls=max_intent_tool_calls,
    )


def superseded_sources(
    summaries: Sequence[IntentExecutionSummary], finding_count: int, indexes: Iterable[int],
) -> frozenset[tuple[str, int]]:
    """The `build_retry_ledger(superseded=...)` argument from positions in the run state's flat
    `findings` (`ExplorationState.superseded_finding_indexes`).

    A tier-aware run records each summary's findings right after the summary, so the flat list
    is the summaries' findings in order. When the counts disagree the positions cannot be
    attributed and nothing is superseded (fail closed: a request stays open)."""
    wanted = set(indexes)
    if not wanted:
        return frozenset()
    if sum(len(summary.findings) for summary in summaries) != finding_count:
        return frozenset()
    sources: set[tuple[str, int]] = set()
    offset = 0
    for summary in summaries:
        for index in range(len(summary.findings)):
            if offset + index in wanted:
                sources.add((summary.intent_id, index))
        offset += len(summary.findings)
    return frozenset(sources)


def _row_check(request: RetryRequest, excluded: Callable[[str], bool] | None = None) -> str:
    """The check token a planner row shows: the key's check when it is a closed token and no
    identifier the round excludes; `other` otherwise (Astra edge case 6)."""
    check = request.key[1]
    if not _CHECK.match(check):
        return OTHER_CHECK
    if excluded is not None and (
        excluded(check) or (isinstance(request.check, str) and excluded(request.check))
    ):
        return OTHER_CHECK
    return check


def _row(item: RetryEntry, excluded: Callable[[str], bool] | None = None) -> dict[str, Any]:
    return {
        "source_intent_id": item.request.source_intent_id,
        "check": _row_check(item.request, excluded),
        "retry_reason": item.request.reason,
        "retry_hint": dict(item.request.hint),
        "retries_left": {"reason": item.reason_left, "target": item.target_left},
    }


def retry_request_rows(ledger: RetryLedger) -> list[dict[str, Any]]:
    """The active requests as rows: identifiers, fixed tokens and integers only. Planner input
    goes through `retry_projection`, which also applies the round's exclusions."""
    return [_row(item) for item in ledger.active()]


@dataclass(frozen=True, slots=True)
class RetryProjection:
    """What one round may disclose of the ledger, and what it must not accept back.

    `rows` is the `lineage_unresolved.retry_requests` list, `total` counts every active
    request. `withheld` names every request source (whatever its state) the round's
    disclosure rules hide; `visible` the intents the round shows as records. A `retry_of`
    naming a withheld or invisible intent is refused as unknown at admission, so admission
    accepts exactly what egress could show and says nothing about hidden intents (BLOCK 5,
    Mythos F6); a withheld request fences no work identity (Mythos F2)."""

    rows: tuple[Mapping[str, Any], ...]
    total: int
    withheld: frozenset[str]
    visible: frozenset[str] = frozenset()

    def hidden(self, intent_id: str) -> bool:
        return intent_id in self.withheld or intent_id not in self.visible


def _disclosable(
    request: RetryRequest, round_input: LineageRoundInput, visible: frozenset[str],
) -> bool:
    exclusion = round_input.exclusion
    source = request.source_intent_id
    return (
        source in visible and bool(INTENT_ID.match(source))
        and not exclusion.excluded_identifier(source)
        and not any(
            type(value) is str and exclusion.excluded_identifier(value)
            for value in request.hint.values()
        )
    )


def retry_projection(ledger: RetryLedger, round_input: LineageRoundInput) -> RetryProjection:
    """The disclosure projection of `ledger` for one round, shared by the payload builder
    (egress) and both `retry_of` gates (admission).

    A source is disclosable only as a visible record of the round's snapshot: not a tombstone
    and not a private document. An identifier the exclusion state names, in the source or a
    hint value, hides the request; an excluded check is shown as `other`; past
    MAX_RETRY_REQUESTS rows an active request is withheld.
    """
    exclusion = round_input.exclusion
    visible = frozenset(
        record.intent_id for record in round_input.snapshot.records
        if not record.redacted and record.visibility is not Visibility.PRIVATE_DOCUMENT
        and not exclusion.excluded_identifier(record.intent_id)
    )
    rows: list[Mapping[str, Any]] = []
    withheld: set[str] = set()
    active = [item for item in ledger.entries if item.state is RetryState.ACTIVE]
    active_ids = {item.request.source_intent_id for item in active}
    for item in ledger.entries:
        source = item.request.source_intent_id
        if not _disclosable(item.request, round_input, visible):
            withheld.add(source)
            continue
        if source not in active_ids:
            continue
        if len(rows) >= MAX_RETRY_REQUESTS:
            withheld.add(source)
            continue
        rows.append(_row(item, exclusion.excluded_identifier))
    return RetryProjection(
        rows=tuple(rows), total=len(active), withheld=frozenset(withheld), visible=visible,
    )


# --------------------------------------------------------------------------- retry_of checks


def _added_links(task: IntentTask, source: IntentTask) -> bool:
    """True when `task` gives its worker an input its source did not have. A reference to the
    source itself is not a change (the source is what failed), and removing a link the source
    had is not one either: a retry with less than its source is the same attempt or worse."""
    ignored = {source.id}
    return bool(
        set(task.prior_intent_refs) - set(source.prior_intent_refs) - ignored
        or set(task.depends_on) - set(source.depends_on) - ignored
        or set(task.discovery_ids) - set(source.discovery_ids)
        or set(task.inputs) - set(source.inputs)
        or any(
            getattr(task, name) and getattr(task, name) != getattr(source, name)
            for name in ("candidate_id", "bola_candidate_id", "xss_chain")
        )
    )


def budget_floor(request: RetryRequest, ledger: RetryLedger) -> tuple[int, int]:
    """(steps, tool calls) a retry of `request` must at least be given: for budget_exhausted,
    each `retry_hint` minimum the worker listed, capped at the per-intent schema maximum when the
    ledger knows it, so the floor is always reachable. (0, 0) for any other reason; 0 for a
    dimension the hint does not list. An unknown maximum does not drop the floor: the hint
    applies as listed, and the engine's post-fit check (`unchanged_retries`) compares it with
    what the run's budget actually gives (ENH-02 review: retry_requests.py:711).

    Without it a retry of 16 -> 17 tool calls answers a request that said 40 were needed and
    spends the key's single per-reason retry on an attempt the worker already called too small
    (ENH-01 review, gap b)."""
    return _hint_floor(request, ledger.max_intent_steps, ledger.max_intent_tool_calls)


def _hint_floor(
    request: RetryRequest, max_steps: int | None, max_tool_calls: int | None,
) -> tuple[int, int]:
    if request.reason != RetryReason.BUDGET_EXHAUSTED:
        return (0, 0)

    def floor(key: str, cap: int | None) -> int:
        hinted = request.hint.get(key)
        if type(hinted) is not int:
            return 0
        return hinted if cap is None else min(hinted, cap)

    return floor("min_steps", max_steps), floor("min_tool_calls", max_tool_calls)


def precondition_changed(
    reason: str, source: IntentTask, retry: IntentTask, floor: tuple[int, int] = (0, 0),
) -> bool:
    """True when `retry` changes what `reason` says stopped `source`. Budgets are compared as
    given: the engine compares again after the round's budget fit (`unchanged_retries`).
    `floor` is the `budget_floor` of the request, which a budget retry must also reach."""
    if reason == RetryReason.BUDGET_EXHAUSTED:
        return (
            (retry.max_tool_calls > source.max_tool_calls or retry.max_steps > source.max_steps)
            and retry.max_steps >= floor[0] and retry.max_tool_calls >= floor[1]
        )
    if reason == RetryReason.WRONG_PROFILE:
        return retry.profile_id != source.profile_id
    return _added_links(retry, source)


def check_retries(
    intents: Sequence[IntentTask], ledger: RetryLedger, *,
    projection: RetryProjection | None = None, refuse_repeats: bool = True,
    retries_only: bool = False,
) -> tuple[tuple[int, RetryRejection], ...]:
    """(position, code) for every intent of one batch that is refused, in order.

    An intent with `retry_of` must answer an open request the round's `projection` discloses
    (any intent it hides is `retry_source_unknown`, whatever it did) within its caps; one
    without `retry_of` must not hand its worker the same work order as an attempt on a key with
    an open (`retry_unlinked`) or closed (`retry_work_closed`) request the round discloses.
    No projection (a planner without lineage input) hides nothing. The batch is
    counted as it would run: an accepted retry spends the budget of its key, so two intents of
    one round cannot together exceed a cap. `refuse_repeats=False` (legacy mode, whose planner
    can neither see requests nor write `retry_of`) leaves intents without `retry_of` alone.
    `retries_only=True` (a round of the final REVIEW sweep, ENH-02) refuses every intent without
    `retry_of` as `retry_sweep_only`; retries are checked as in any other round.
    """
    out: list[tuple[int, RetryRejection]] = []
    answered: set[str] = set()
    spent_reason: dict[tuple[tuple[str, str], str], int] = {}
    spent_target: dict[tuple[str, str], int] = {}
    for position, task in enumerate(intents):
        source = task.retry_of
        code: RetryRejection | None = None
        if source is None:
            if retries_only:
                code = RetryRejection.SWEEP_RETRIES_ONLY
            elif refuse_repeats:
                code = ledger.repeat_rejection(
                    task, projection.withheld if projection is not None else frozenset(),
                )
            if code is not None:
                out.append((position, code))
            continue
        entry = ledger.entry(source) if isinstance(source, str) else None
        source_task = ledger.tasks.get(source) if isinstance(source, str) else None
        if (
            not isinstance(source, str) or source == task.id or source not in ledger.executed
            or source_task is None
            or (projection is not None and projection.hidden(source))
        ):
            code = RetryRejection.SOURCE_UNKNOWN
        elif entry is None:
            code = RetryRejection.NOT_REQUESTED
        elif source in answered:
            code = RetryRejection.DUPLICATE
        elif entry.state is RetryState.CAP_EXHAUSTED:
            code = RetryRejection.CAP_EXHAUSTED
        elif entry.state is not RetryState.ACTIVE:
            code = RetryRejection.NOT_ACTIVE
        else:
            request = entry.request
            slot = (request.key, request.reason)
            if (
                entry.reason_left - spent_reason.get(slot, 0) < 1
                or entry.target_left - spent_target.get(request.key, 0) < 1
            ):
                code = RetryRejection.CAP_EXHAUSTED
            elif _normal_target(task.target) != _normal_target(source_task.target):
                code = RetryRejection.TARGET_CHANGED
            elif not precondition_changed(
                request.reason, source_task, task, budget_floor(request, ledger),
            ):
                code = RetryRejection.UNCHANGED
            else:
                answered.add(source)
                spent_reason[slot] = spent_reason.get(slot, 0) + 1
                spent_target[request.key] = spent_target.get(request.key, 0) + 1
        if code is not None:
            out.append((position, code))
    return tuple(out)


def unchanged_retries(
    intents: Sequence[IntentTask], ledger: RetryLedger,
) -> tuple[tuple[str, RetryRejection], ...]:
    """(intent ID, UNCHANGED) for every admitted retry that, as fitted to the round's budget,
    no longer changes what its request names (BLOCK 3): the engine's budget fit may clamp a
    larger budget back to the source's, or below the request's `budget_floor`. Retries without
    an entry or source are left alone: `check_retries` already refused them before the fit."""
    out: list[tuple[str, RetryRejection]] = []
    for task in intents:
        if task.retry_of is None:
            continue
        entry = ledger.entry(task.retry_of)
        source = ledger.tasks.get(task.retry_of)
        if entry is None or source is None:
            continue
        if not precondition_changed(
            entry.request.reason, source, task, budget_floor(entry.request, ledger),
        ):
            out.append((task.id, RetryRejection.UNCHANGED))
    return tuple(out)


def dependents_of(intents: Sequence[IntentTask], ids: Iterable[str]) -> tuple[str, ...]:
    """The IDs of `intents` whose `depends_on` reaches one of `ids`, directly or through
    another such intent, in batch order; `ids` themselves are not included. One round's
    intents can only depend on intents of the same round, so a dependent of a removed intent
    can never start."""
    removed = set(ids)
    out: list[str] = []
    changed = True
    while changed:
        changed = False
        for task in intents:
            if task.id in removed:
                continue
            if any(dep in removed for dep in task.depends_on):
                removed.add(task.id)
                out.append(task.id)
                changed = True
    order = {task.id: position for position, task in enumerate(intents)}
    return tuple(sorted(out, key=lambda identifier: order[identifier]))


def retry_skip_detail(code: RetryRejection) -> str:
    """`IncompleteWork.detail` of an intent the engine skipped for a retry rule. A logged
    contract: `retry_of:<code>` (Mythos F7, one constructor for both engine paths)."""
    return f"retry_of:{RetryRejection(code).value}"


@dataclass(frozen=True, slots=True)
class RetryFilter:
    """The result of `without_rejected_retries`.

    `kept_requests` holds, per permission request of the filtered decision, its position in
    the decision as received, so a caller that tracks requests by their original index (the
    lineage admission's `current_requests` and its grant fence) remaps instead of going stale
    (BLOCK 4)."""

    decision: PlannerDecision
    refused: tuple[tuple[str, RetryRejection], ...]
    kept_requests: tuple[int, ...]


def without_rejected_retries(
    decision: PlannerDecision, ledger: RetryLedger, *,
    projection: RetryProjection | None = None, refuse_repeats: bool = True,
    retries_only: bool = False,
) -> RetryFilter:
    """Drop the intents `check_retries` refuses, and every intent of the batch whose
    `depends_on` reaches one of them (`retry_dependency_refused`); keep every other intent.

    A permission request mapped only to dropped intents is removed and the indexes are
    renumbered; a shared one keeps its other intents. The decision is returned unchanged when
    nothing is refused. Dropping the dependents here, before the permission gate, is what
    keeps a dependent that could never start from receiving a grant (ENH-02 review BLOCK 1).
    """
    refused = check_retries(
        decision.intents, ledger, projection=projection, refuse_repeats=refuse_repeats,
        retries_only=retries_only,
    )
    if refused:
        gone_ids = {decision.intents[position].id for position, _ in refused}
        dependents = set(dependents_of(decision.intents, gone_ids))
        refused = tuple(sorted(
            (*refused,
             *((position, RetryRejection.DEPENDENCY_REFUSED)
               for position, task in enumerate(decision.intents) if task.id in dependents)),
            key=lambda item: item[0],
        ))
    if not refused:
        return RetryFilter(decision, (), tuple(range(len(decision.permission_requests))))
    dropped = tuple((decision.intents[position].id, code) for position, code in refused)
    positions = {position for position, _ in refused}
    gone = {intent_id for intent_id, _ in dropped}
    requests: list[Mapping[str, Any]] = []
    kept: list[int] = []
    mapping: dict[int, tuple[str, ...]] = {}
    for index, request in enumerate(decision.permission_requests):
        owners = decision.permission_intents.get(index)
        if owners is not None:
            remaining = tuple(owner for owner in owners if owner not in gone)
            if not remaining:
                continue
            mapping[len(requests)] = remaining
        requests.append(request)
        kept.append(index)
    filtered = replace(
        decision,
        intents=tuple(
            task for position, task in enumerate(decision.intents) if position not in positions
        ),
        permission_requests=tuple(requests),
        permission_intents=mapping,
    )
    return RetryFilter(filtered, dropped, tuple(kept))


# --------------------------------------------------------------------------- final REVIEW sweep


# Why the sweep phase ended (the `reason` of `final_review_sweep_finished`). Logged contract.
SWEEP_END_ROUNDS = "rounds_exhausted"        # every allowed sweep round was used
SWEEP_END_COMPLETED = "planner_completed"    # the planner declared complete during the sweep
SWEEP_END_REFUSED = "refused_only"           # a sweep round proposed nothing the host accepts
SWEEP_END_STOPPED = "run_stopped"            # the run ended for another reason first


@dataclass(frozen=True, slots=True)
class SweepFacts:
    """What the host knows, when the planner declares the run complete, about whether an open
    request could now be answered (ENH-02). Built by `build_sweep_facts`; host values only.

    `remaining_steps` / `remaining_tool_calls` are what one retry could still be given from
    the run's budget, `max_intent_*` the per-intent schema maxima (None: unknown). `profiles`
    is the run's capability snapshot (None: unknown). `finished` orders the executed intents,
    `logins` names those with a successful login, `shareable` maps every intent a retry may
    name in `prior_intent_refs` (a visible, shareable record of the round) to its round."""

    sources: Mapping[str, IntentTask]
    remaining_steps: int
    remaining_tool_calls: int
    max_intent_steps: int | None = None
    max_intent_tool_calls: int | None = None
    profiles: frozenset[str] | None = None
    finished: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({}))
    logins: frozenset[str] = frozenset()
    shareable: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({}))


def build_sweep_facts(
    ledger: RetryLedger, round_input: LineageRoundInput,
    summaries: Iterable[IntentExecutionSummary], *,
    remaining_steps: int, remaining_tool_calls: int, profiles: Set[str] | None,
    excluded: Callable[[str], bool] | None = None,
) -> SweepFacts:
    """The sweep facts of one round: the source tasks and schema maxima of `ledger`, the
    finish order and logins of `summaries`, and the shareable records `round_input` shows.
    `excluded` is a later exclusion test than the round's (the host's state when the planner
    declared complete): a record it names is not shareable either."""
    exclusion = round_input.exclusion
    finished: dict[str, int] = {}
    logins: set[str] = set()
    for seq, summary in enumerate(summaries):
        finished[summary.intent_id] = seq
        if any(result.ok for result in summary.login_results):
            logins.add(summary.intent_id)
    return SweepFacts(
        sources=ledger.tasks,
        remaining_steps=remaining_steps, remaining_tool_calls=remaining_tool_calls,
        max_intent_steps=ledger.max_intent_steps,
        max_intent_tool_calls=ledger.max_intent_tool_calls,
        profiles=None if profiles is None else frozenset(profiles),
        finished=MappingProxyType(finished), logins=frozenset(logins),
        shareable=MappingProxyType({
            record.intent_id: record.round_index for record in round_input.snapshot.records
            if not record.redacted and record.visibility is Visibility.SHAREABLE
            and not exclusion.excluded_identifier(record.intent_id)
            and (excluded is None or not excluded(record.intent_id))
        }),
    )


def _capped(value: int, cap: int | None) -> int:
    return value if cap is None else min(value, cap)


def _new_ref(source: IntentTask, intent_id: str) -> bool:
    """True when naming `intent_id` in `prior_intent_refs` gives a retry of `source` an input
    the source did not have (the rule of `_added_links`)."""
    return (
        intent_id != source.id and intent_id not in source.prior_intent_refs
        and intent_id not in source.depends_on
    )


def resolvable(entry: RetryEntry, facts: SweepFacts) -> bool:
    """Whether a retry of `entry` could now change what its reason names, so that
    `check_retries` would admit it. Each reason has one host-checkable condition:

    - budget_exhausted: the run can still give one intent strictly more steps or tool calls
      than the source had, and at least the request's `budget_floor`;
    - wrong_profile: the run's snapshot holds another profile;
    - auth_expired: an intent that finished after the source logged in successfully and is
      shareable, so the retry can name it in `prior_intent_refs`;
    - precondition_missing: a shareable intent of a later round than the request exists that
      the source did not already name.

    A False answer only keeps the request out of the sweep: its REVIEW stays as reported."""
    request = entry.request
    source = facts.sources.get(request.source_intent_id)
    if source is None:
        return False
    if request.reason == RetryReason.BUDGET_EXHAUSTED:
        steps = _capped(facts.remaining_steps, facts.max_intent_steps)
        tools = _capped(facts.remaining_tool_calls, facts.max_intent_tool_calls)
        floor_steps, floor_tools = _hint_floor(
            request, facts.max_intent_steps, facts.max_intent_tool_calls,
        )
        return (
            steps >= max(1, floor_steps) and tools >= floor_tools
            and (source.max_tool_calls == 0 or tools >= 1)
            and (steps > source.max_steps or tools > source.max_tool_calls)
        )
    if request.reason == RetryReason.WRONG_PROFILE:
        return bool(facts.profiles) and bool(facts.profiles - {source.profile_id})
    if request.reason == RetryReason.AUTH_EXPIRED:
        after = facts.finished.get(source.id)
        return after is not None and any(
            intent_id in facts.shareable and _new_ref(source, intent_id)
            and facts.finished.get(intent_id, -1) > after
            for intent_id in facts.logins
        )
    if request.reason == RetryReason.PRECONDITION_MISSING:
        return any(
            round_index > request.round_index and _new_ref(source, intent_id)
            for intent_id, round_index in facts.shareable.items()
        )
    return False


def sweep_candidates(
    ledger: RetryLedger, projection: RetryProjection, facts: SweepFacts, *,
    excluded: Callable[[str], bool] | None = None,
) -> tuple[RetryEntry, ...]:
    """The requests a final REVIEW sweep is worth starting for: active, disclosed by the round's
    `projection` (the planner can name them) and `resolvable`.

    `excluded` is the host's exclusion test at the moment the sweep would start; a request
    whose source or a hint value it names is no candidate, so the start event never names an
    identifier excluded after the round was issued (ENH-02 review BLOCK 2).

    A terminal REVIEW never enters the ledger, and a retried, resolved or cap-exhausted request
    is excluded by its state, so nothing here filters terminal blockers by name."""
    return tuple(
        item for item in ledger.active()
        if not projection.hidden(item.request.source_intent_id)
        and (excluded is None or not _excluded_request(item.request, excluded))
        and resolvable(item, facts)
    )


def _excluded_request(request: RetryRequest, excluded: Callable[[str], bool]) -> bool:
    return excluded(request.source_intent_id) or any(
        type(value) is str and excluded(value) for value in request.hint.values()
    )


def sweep_marker(round_number: int, rounds_left: int) -> dict[str, Any]:
    """The `lineage_unresolved.final_review_sweep` object of one sweep round: fixed keys, one
    boolean and two integers. `round` is 1-based, `rounds_left` counts the sweep rounds after
    this one."""
    if (
        type(round_number) is not int or type(rounds_left) is not int
        or not 1 <= round_number <= MAX_FINAL_REVIEW_SWEEP_ROUNDS
        or not 0 <= rounds_left < MAX_FINAL_REVIEW_SWEEP_ROUNDS
    ):
        raise ValueError("final_review_sweep round and rounds_left are out of range")
    return {"active": True, "round": round_number, "rounds_left": rounds_left}
