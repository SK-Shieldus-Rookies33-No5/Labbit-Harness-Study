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
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from base_harness.types import (
    Finding,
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
_INTENT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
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
        " max_steps than the source had, wrong_profile a different profile_id, auth_expired"
        " and precondition_missing a new depends_on, prior_intent_refs, discovery_ids or"
        " candidate"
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


# --------------------------------------------------------------------------- ledger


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

    def active(self) -> tuple[RetryEntry, ...]:
        return tuple(item for item in self.entries if item.state is RetryState.ACTIVE)

    def entry(self, intent_id: str) -> RetryEntry | None:
        return next(
            (item for item in self.entries if item.request.source_intent_id == intent_id), None
        )


def _key(target: object, check: object) -> tuple[str, str]:
    return (
        target.strip() if isinstance(target, str) else "",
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


def build_retry_ledger(
    decisions: Iterable[PlannerDecision], summaries: Iterable[IntentExecutionSummary], *,
    max_per_reason: int, max_per_target: int,
) -> RetryLedger:
    """The run's retry requests and what became of each.

    A retry is counted when an intent whose `retry_of` names a request's source has run (it has
    a worker summary); a skipped retry spends nothing and its request stays open. The retry
    inherits the logical key of its source, so a chain keeps counting against one key even when
    a worker words the target differently. An intent records at most one request: the first
    finding with valid metadata.
    """
    tasks: dict[str, IntentTask] = {}
    for decision in decisions:
        for task in decision.intents:
            tasks[task.id] = task
    requests: dict[str, RetryRequest] = {}
    retried_by: dict[str, str] = {}
    resolved: set[str] = set()
    chain_key: dict[str, tuple[str, str]] = {}
    per_reason: dict[tuple[tuple[str, str], str], int] = {}
    per_target: dict[tuple[str, str], int] = {}
    executed: list[str] = []
    for summary in summaries:
        intent_id = summary.intent_id
        executed.append(intent_id)
        task = tasks.get(intent_id)
        source = task.retry_of if task is not None else None
        if (
            source and source != intent_id and source in requests and source not in retried_by
            and source not in resolved
        ):
            answered = requests[source]
            retried_by[source] = intent_id
            chain_key[intent_id] = answered.key
            slot = (answered.key, answered.reason)
            per_reason[slot] = per_reason.get(slot, 0) + 1
            per_target[answered.key] = per_target.get(answered.key, 0) + 1
        own: RetryRequest | None = None
        for finding in summary.findings:
            own_key = _key(finding.target or summary.target, finding.check)
            if Verdict(finding.verdict) is not Verdict.REVIEW:
                # A decided outcome for the same target and check settles every open request.
                resolved.update(
                    other for other, request in requests.items()
                    if other != intent_id and other not in retried_by
                    and own_key in (request.key, _key(request.target, request.check))
                )
                continue
            parsed = _own_request(finding)
            if parsed is None or own is not None or intent_id in requests:
                continue
            own = RetryRequest(
                source_intent_id=intent_id, round_index=summary.round_index, reason=parsed[0],
                hint=parsed[1], check=finding.check, target=finding.target or summary.target,
                key=chain_key.get(intent_id, own_key),
            )
        if own is not None and _INTENT_ID.match(intent_id):
            requests[intent_id] = own
    entries: list[RetryEntry] = []
    for intent_id, request in requests.items():
        reason_left = max(0, max_per_reason - per_reason.get((request.key, request.reason), 0))
        target_left = max(0, max_per_target - per_target.get(request.key, 0))
        if intent_id in retried_by:
            state = RetryState.RETRIED
        elif intent_id in resolved:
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
    )


def retry_request_rows(ledger: RetryLedger) -> list[dict[str, Any]]:
    """The active requests as planner-facing rows: identifiers, fixed tokens and integers only."""
    return [
        {
            "source_intent_id": item.request.source_intent_id,
            "check": (
                item.request.key[1] if _CHECK.match(item.request.key[1]) else OTHER_CHECK
            ),
            "retry_reason": item.request.reason,
            "retry_hint": dict(item.request.hint),
            "retries_left": {"reason": item.reason_left, "target": item.target_left},
        }
        for item in ledger.active()
    ]


# --------------------------------------------------------------------------- retry_of checks


def _links(task: IntentTask, source: str) -> tuple[Any, ...]:
    """What gives a worker a different session or precondition than its source had. A reference
    to the source itself is not a change: the source is what failed."""
    return (
        frozenset(task.prior_intent_refs) - {source},
        frozenset(task.depends_on),
        frozenset(task.discovery_ids),
        tuple(task.inputs),
        task.candidate_id,
        task.bola_candidate_id,
        task.xss_chain,
    )


def precondition_changed(reason: str, source: IntentTask, retry: IntentTask) -> bool:
    """True when `retry` changes what `reason` says stopped `source`."""
    if reason == RetryReason.BUDGET_EXHAUSTED:
        return (
            retry.max_tool_calls > source.max_tool_calls or retry.max_steps > source.max_steps
        )
    if reason == RetryReason.WRONG_PROFILE:
        return retry.profile_id != source.profile_id
    return _links(retry, source.id) != _links(source, source.id)


def check_retries(
    intents: Sequence[IntentTask], ledger: RetryLedger,
) -> tuple[tuple[int, RetryRejection], ...]:
    """(position, code) for every intent of one batch whose `retry_of` is refused, in order.

    The batch is counted as it would run: an accepted retry spends the budget of its key, so
    two intents of one round cannot together exceed a cap.
    """
    out: list[tuple[int, RetryRejection]] = []
    answered: set[str] = set()
    spent_reason: dict[tuple[tuple[str, str], str], int] = {}
    spent_target: dict[tuple[str, str], int] = {}
    for position, task in enumerate(intents):
        source = task.retry_of
        if source is None:
            continue
        code: RetryRejection | None = None
        entry = ledger.entry(source) if isinstance(source, str) else None
        source_task = ledger.tasks.get(source) if isinstance(source, str) else None
        if (
            not isinstance(source, str) or source == task.id or source not in ledger.executed
            or source_task is None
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
            elif task.target.strip() != source_task.target.strip():
                code = RetryRejection.TARGET_CHANGED
            elif not precondition_changed(request.reason, source_task, task):
                code = RetryRejection.UNCHANGED
            else:
                answered.add(source)
                spent_reason[slot] = spent_reason.get(slot, 0) + 1
                spent_target[request.key] = spent_target.get(request.key, 0) + 1
        if code is not None:
            out.append((position, code))
    return tuple(out)


def without_rejected_retries(
    decision: PlannerDecision, ledger: RetryLedger,
) -> tuple[PlannerDecision, tuple[tuple[str, RetryRejection], ...]]:
    """Drop the intents whose `retry_of` is refused; keep every other intent.

    Returns the decision and (intent ID, code) per dropped intent. A permission request mapped
    only to dropped intents is removed and the indexes are renumbered; a shared one keeps its
    other intents. The decision is returned unchanged when nothing is refused.
    """
    refused = check_retries(decision.intents, ledger)
    if not refused:
        return decision, ()
    dropped = tuple((decision.intents[position].id, code) for position, code in refused)
    positions = {position for position, _ in refused}
    gone = {intent_id for intent_id, _ in dropped}
    requests: list[Mapping[str, Any]] = []
    mapping: dict[int, tuple[str, ...]] = {}
    for index, request in enumerate(decision.permission_requests):
        owners = decision.permission_intents.get(index)
        if owners is not None:
            kept = tuple(owner for owner in owners if owner not in gone)
            if not kept:
                continue
            mapping[len(requests)] = kept
        requests.append(request)
    return (
        replace(
            decision,
            intents=tuple(
                task for position, task in enumerate(decision.intents)
                if position not in positions
            ),
            permission_requests=tuple(requests),
            permission_intents=mapping,
        ),
        dropped,
    )
