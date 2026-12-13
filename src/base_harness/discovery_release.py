"""Iter43 slice C: one host policy for every release of a discovery record.

RFC revision 6, sections 3.3 and 6.2 (`docs/engineering/iter43-rfc.md`). Everything a
discovery needs before it may leave the private state lives here; the engine, the planner, the
application and the trace reader only call into it.

* `DiscoveryReleasePolicy` decides one record: `released`, `suspended` or `withheld(reason)`.
  Its `DiscoveryLedger` admits a `record_discovery` call with the same decision, so the reply
  and the run's record agree by construction.
* `ReleaseController` is the accumulator's release state, its decision memory (per record key
  under a coverage key) and the seal. A controller without a policy releases nothing.
* `release_public_state` and `withhold_all_discoveries` are the two public projections; rule D
  (`withhold_matching`) replaces public decision text that quotes an unreleased record.
* `SnapshotObserver` installs live snapshots in build order and nothing after the seal.
* `routed_item_text` builds the bounded item a routed worker receives at delivery.
* `trace_decision_content` is the closed projection of a planner turn in the node trace.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from threading import Lock
from typing import Any
from urllib.parse import unquote, unquote_plus

from base_harness.intent_context import SAFE_TOKEN, ExclusionEpoch, ExclusionState
from base_harness.redaction import (
    _PUBLIC_CONTEXT_HANDLE,
    mask_known_secrets,
    sanitize_output_text,
)
from base_harness.types import (
    DISCOVERY_KINDS,
    Discovery,
    DiscoveryReleaseState,
    ExplorationState,
    IntentExecutionSummary,
    PlannerAction,
    PlannerDecision,
    ToolContext,
    ToolOutput,
    WorkerExecutionArtifact,
    discovery_id,
    redact_event_data,
    released_discoveries,
)

# Fixed public texts (README contract entries; never renamed).
WITHHELD_TEXT = "[withheld]"
INVALID_KIND = "<invalid>"
DISPLAY_RECORDED = "discovery recorded"
DISPLAY_REFUSED = "discovery not recorded"

# Reason codes of `discovery_release_changed` (logged strings, a compatibility contract).
REASON_SANITIZER = "sanitizer_alters"
REASON_SECRET = "secret_match"
REASON_CONTEXT = "context_reference"
REASON_IDENTIFIER = "identifier_excluded"
REASON_COVERAGE = "coverage_unverified"
RELEASE_REASON_CODES = (
    REASON_SANITIZER, REASON_SECRET, REASON_CONTEXT, REASON_IDENTIFIER, REASON_COVERAGE,
)

# Budgets (RFC J-8).
MAX_WORKER_DISCOVERIES = 50
MAX_SOURCE_CALL_ID_CHARS = 128
PLANNER_VALUE_CHARS = 300
PLANNER_FOLLOWERS = 8
PLANNER_LIST_CHARS = 64_000
PLANNER_LIST_ITEMS = 100
ROUTED_ITEM_CHARS = 4096
PUBLIC_NODE_LABEL_CHARS = 200
# `redact_event_data` with its cut disabled: longer than any text the policy is asked about.
_NO_CUT = 1 << 30

# Fixed refusal sentences of the ledger. None quotes the submitted text.
REFUSAL_UNBOUND = "discovery not recorded: this worker has no run binding"
REFUSAL_CHANGED = (
    "discovery not recorded: a recorded discovery cannot be changed; this kind and value "
    "were already recorded with another note or source_call_id"
)
REFUSAL_LIMIT = (
    f"discovery not recorded: this worker already recorded {MAX_WORKER_DISCOVERIES} "
    "discoveries"
)
REFUSAL_SOURCE = (
    "source_call_id must be the call_id of a successful tool call of this worker "
    "whose result showed the value"
)
REFUSAL_BY_REASON: Mapping[str, str] = {
    REASON_SANITIZER: (
        "discovery not recorded: a public sanitizer would rewrite the value or the note "
        "(for example a bare local path or a credential-like text); record the full URL "
        "or a plain value instead"
    ),
    REASON_SECRET: (
        "discovery not recorded: the value or the note contains a credential of this run"
    ),
    REASON_CONTEXT: (
        "discovery not recorded: the value or the note names an authentication context"
    ),
    REASON_IDENTIFIER: "discovery not recorded: an identifier of this record is excluded",
}
REFUSAL_TEXTS = frozenset({
    REFUSAL_UNBOUND, REFUSAL_CHANGED, REFUSAL_LIMIT, REFUSAL_SOURCE, *REFUSAL_BY_REASON.values(),
})


class Outcome(StrEnum):
    RELEASED = "released"
    SUSPENDED = "suspended"
    WITHHELD = "withheld"


@dataclass(frozen=True, slots=True)
class Decision:
    outcome: Outcome
    reason: str = ""


RELEASED = Decision(Outcome.RELEASED)
SUSPENDED = Decision(Outcome.SUSPENDED, REASON_COVERAGE)

RecordKey = tuple[str, str, str, str, str, str]


def record_key(record: Discovery) -> RecordKey:
    """The unit of a decision (3.3): kind, value, note and the three source fields."""
    return (
        record.kind, record.value, record.note, record.source_intent_id,
        record.source_worker_run_id, record.source_call_id,
    )


class PolicyClosed(RuntimeError):
    """The run's policy was closed: nothing can be certified any more."""


# --------------------------------------------------------------------------- rule D


def shown_text(record: Discovery) -> str:
    """What the planner is shown of a value: its first 300 code points."""
    return record.value[:PLANNER_VALUE_CHARS]


def needles(records: Iterable[Discovery]) -> tuple[str, ...]:
    """The shown text and the nonempty note of each record, without repeats."""
    found: dict[str, None] = {}
    for record in records:
        if record.value:
            found.setdefault(shown_text(record), None)
        if record.note:
            found.setdefault(record.note, None)
    return tuple(found)


def _matches(text: str, terms: Sequence[str]) -> bool:
    if not text or not terms:
        return False
    forms = dict.fromkeys((text, unquote(text), unquote_plus(text)))
    return any(term in form for form in forms for term in terms)


def withhold_matching(text: str, records: Iterable[Discovery]) -> str:
    """`text`, or `[withheld]` when it or a decoded form contains a needle of `records`."""
    if not isinstance(text, str):
        return text
    return WITHHELD_TEXT if _matches(text, needles(records)) else text


def _all_records(state: ExplorationState) -> tuple[Discovery, ...]:
    return tuple(record for summary in state.summaries for record in summary.discoveries)


def released_ids(state: ExplorationState) -> frozenset[str]:
    """IDs this state releases. A state without a release state releases nothing (fail closed)."""
    release = state.discovery_release
    if release is None or release.suspended:
        return frozenset()
    return frozenset(
        record.discovery_id for record in _all_records(state)
        if record.discovery_id not in release.withheld_ids
    )


def unreleased_records(state: ExplorationState) -> tuple[Discovery, ...]:
    """Records the planner payload does not show, by the accessor it reads them through
    (`released_discoveries`). The engine always builds the planner state with a release
    state; a state without one is a direct caller's and shows its records as they are."""
    released = {
        r.discovery_id for s in state.summaries for r in released_discoveries(state, s)
    }
    return tuple(r for r in _all_records(state) if r.discovery_id not in released)


def scrubbed_rounds(state: ExplorationState) -> frozenset[int]:
    """`round_index` of every decision whose summary rule D replaces in the planner payload."""
    terms = needles(unreleased_records(state))
    if not terms:
        return frozenset()
    return frozenset(d.round_index for d in state.decisions if _matches(d.summary, terms))


def planner_release_stamp(state: ExplorationState) -> tuple[int, frozenset[int]]:
    """Rule R: `(withdrawals, scrubbed)` of the request built from `state`."""
    release = state.discovery_release
    withdrawals = release.withdrawals if release is not None else 0
    return withdrawals, scrubbed_rounds(state)


def withheld_ids(state: ExplorationState) -> frozenset[str]:
    """Recorded IDs the planner payload does not show: the records rule D takes needles from."""
    return frozenset(r.discovery_id for r in unreleased_records(state))


def withholding(state: ExplorationState) -> Callable[[str], bool]:
    """Rule D's match for the planner request built from `state` (its decoded forms too)."""
    terms = needles(unreleased_records(state))
    return lambda text: _matches(text, terms)


def withheld_count(state: ExplorationState) -> int:
    """Recorded IDs the planner payload does not show (`discovery_withheld_count`)."""
    return len(withheld_ids(state))


# --------------------------------------------------------------------------- projections


def _public_decision(
    decision: PlannerDecision, terms: Sequence[str], keep_ids: frozenset[str] | None,
) -> PlannerDecision:
    intents = tuple(
        item if not item.discovery_ids else replace(
            item,
            discovery_ids=(
                () if keep_ids is None
                else tuple(i for i in item.discovery_ids if i in keep_ids)
            ),
        )
        for item in decision.intents
    )
    summary = WITHHELD_TEXT if _matches(decision.summary, terms) else decision.summary
    stop_reason = (
        WITHHELD_TEXT if _matches(decision.stop_reason, terms) else decision.stop_reason
    )
    if (
        intents == decision.intents and summary == decision.summary
        and stop_reason == decision.stop_reason
    ):
        return decision
    return replace(decision, intents=intents, summary=summary, stop_reason=stop_reason)


def _project(
    state: ExplorationState,
    keep_ids: frozenset[str],
    unreleased: Sequence[Discovery],
    extra_withheld: int = 0,
) -> ExplorationState:
    """Reduce `state` to the records of `keep_ids`, apply rule D with `unreleased`."""
    records = _all_records(state)
    first: dict[str, Discovery] = {}
    for record in records:
        first.setdefault(record.discovery_id, record)
    dropped = {f"discovery:{i}" for i in first if i not in keep_ids}
    nodes = []
    for node in state.nodes:
        if node.node_id in dropped:
            continue
        if node.kind == "discovery" and node.node_id.startswith("discovery:"):
            record = first.get(node.node_id.removeprefix("discovery:"))
            if record is not None:
                label = f"{record.kind} {record.value}"[:PUBLIC_NODE_LABEL_CHARS]
                if node.label != label:
                    node = replace(node, label=label)
        nodes.append(node)
    edges = tuple(
        edge for edge in state.edges
        if edge.source_id not in dropped and edge.target_id not in dropped
    )
    summaries = tuple(
        summary if all(r.discovery_id in keep_ids for r in summary.discoveries)
        else replace(
            summary,
            discoveries=tuple(r for r in summary.discoveries if r.discovery_id in keep_ids),
        )
        for summary in state.summaries
    )
    terms = needles(unreleased)
    decisions = tuple(
        _public_decision(d, terms, keep_ids) for d in state.decisions
    )
    count = len(set(first) - keep_ids) + extra_withheld
    return replace(
        state,
        summaries=summaries,
        nodes=tuple(nodes),
        edges=edges,
        decisions=decisions,
        discovery_release=None,
        discovery_withheld_count=count,
    )


def release_public_state(state: ExplorationState) -> ExplorationState:
    """The public projection of a private state under its own release state (3.3)."""
    keep = released_ids(state)
    unreleased = tuple(r for r in _all_records(state) if r.discovery_id not in keep)
    return _project(state, keep, unreleased)


def withhold_all_discoveries(state: ExplorationState) -> ExplorationState:
    """The failure projection: every record unreleased. Works on a private state and on an
    installed public snapshot alike; it needs no index and cannot fail open."""
    records = _all_records(state)
    return _project(state, frozenset(), records, extra_withheld=state.discovery_withheld_count)


def public_summary(
    summary: IntentExecutionSummary, keep_ids: frozenset[str]
) -> IntentExecutionSummary:
    if all(r.discovery_id in keep_ids for r in summary.discoveries):
        return summary
    return replace(
        summary, discoveries=tuple(r for r in summary.discoveries if r.discovery_id in keep_ids)
    )


def public_artifacts(
    artifacts: Mapping[str, WorkerExecutionArtifact], keep_ids: frozenset[str]
) -> dict[str, WorkerExecutionArtifact]:
    return {
        key: artifact if artifact.summary is None
        else replace(artifact, summary=public_summary(artifact.summary, keep_ids))
        for key, artifact in artifacts.items()
    }


# --------------------------------------------------------------------------- the policy


def _sanitizers_alter(text: str, known: Sequence[str]) -> bool:
    if not text:
        return False
    return (
        sanitize_output_text(text) != text
        or redact_event_data(text, max_str_chars=_NO_CUT) != text
        or (bool(known) and mask_known_secrets(text, list(known)) != text)
    )


class DiscoveryReleasePolicy:
    """The host's release decision for the discoveries of one engine run (3.3).

    Built by the application next to `_RunLineageHost`, from the run's transaction store, the
    context IDs of its auth store and its known-secret list, bound to the engine's run ID. It
    returns no value and stores nothing but a closed flag; the ledger is part of it.
    """

    def __init__(
        self,
        store: Any,
        run_id: str,
        *,
        context_ids: Callable[[], frozenset[str]] | None = None,
        known_secrets: Callable[[], Sequence[str]] | None = None,
    ) -> None:
        self._store = store
        self.run_id = run_id
        self._context_ids = context_ids or frozenset
        self._known_secrets = known_secrets or tuple
        self._closed = False
        self._lock = Lock()
        # The run's index exists from the start, so `index_present` is False only after the
        # index was cleared (RFC J-6: a proof needs both `verified` and `index_present`).
        register = getattr(store, "register_run_secrets", None)
        if callable(register):
            register(run_id)
        self.ledger = DiscoveryLedger(self)

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        """First statement of the run's resource close, before the index is cleared."""
        with self._lock:
            self._closed = True
        self.ledger.clear()

    def _check_open(self) -> None:
        if self._closed:
            raise PolicyClosed("discovery release policy closed")

    def coverage_verified(self) -> bool:
        """Step 1. Both halves of the store's answer: an index that was cleared, with the
        durable sink detached, reads `verified` without an index and is not verified here."""
        self._check_open()
        coverage = self._store.run_secret_coverage(self.run_id)
        return bool(coverage.verified and coverage.index_present)

    def known_secrets(self) -> tuple[str, ...]:
        return tuple(s for s in self._known_secrets() if isinstance(s, str) and s)

    def coverage_key(self) -> tuple[Any, ...]:
        """What a remembered decision depends on: exclusion epoch and the known-secret list."""
        self._check_open()
        secrets, complete = self._store.run_secret_epoch(self.run_id)
        digest = hashlib.sha256(
            "\0".join(sorted(self.known_secrets())).encode("utf-8")
        ).hexdigest()
        return (secrets, complete, len(self._context_ids()), digest)

    def _exclusion(self, context_ids: frozenset[str]) -> ExclusionState:
        secrets, complete = self._store.run_secret_epoch(self.run_id)
        store, run_id = self._store, self.run_id
        return ExclusionState(
            run_id, ExclusionEpoch(len(context_ids), secrets, complete), context_ids,
            lambda text: store.run_text_contains_secret(run_id, text),
        )

    def decide_record(self, record: Discovery) -> Decision:
        """Steps 2 to 4 for one record; coverage was verified by the caller."""
        self._check_open()
        known = self.known_secrets()
        texts = (record.value, record.note)
        if any(_sanitizers_alter(text, known) for text in texts):
            return Decision(Outcome.WITHHELD, REASON_SANITIZER)
        context_ids = frozenset(self._context_ids())
        unanswered = False
        for text in texts:
            if not text:
                continue
            for form in dict.fromkeys((text, unquote(text), unquote_plus(text))):
                if any(cid and cid in form for cid in context_ids) or (
                    _PUBLIC_CONTEXT_HANDLE.search(form)
                ):
                    return Decision(Outcome.WITHHELD, REASON_CONTEXT)
                probe = self._store.run_text_contains_secret(self.run_id, form)
                if probe is True:
                    return Decision(Outcome.WITHHELD, REASON_SECRET)
                if probe is not False:
                    unanswered = True
        if unanswered:
            return SUSPENDED
        exclusion = self._exclusion(context_ids)
        for identifier in (
            record.discovery_id, record.source_call_id, record.source_intent_id,
            record.source_worker_run_id,
        ):
            if exclusion.excluded_identifier(identifier):
                return Decision(Outcome.WITHHELD, REASON_IDENTIFIER)
        return RELEASED

    def decide(self, record: Discovery) -> Decision:
        """The single decision of 3.3, used for admission; any exception suspends."""
        try:
            if not self.coverage_verified():
                return SUSPENDED
            return self.decide_record(record)
        except Exception:
            return SUSPENDED


@dataclass(frozen=True, slots=True)
class LedgerRecord:
    """One admitted `record_discovery` call, as submitted."""

    discovery_id: str
    kind: str
    value: str
    note: str
    source_call_id: str
    intent_id: str
    reply: str


class DiscoveryLedger:
    """Pending admission at tool time (3.3). At most 50 records per live worker."""

    def __init__(self, policy: DiscoveryReleasePolicy) -> None:
        self._policy = policy
        self._lock = Lock()
        self._records: dict[str, dict[str, LedgerRecord]] = {}

    def admit(self, arguments: Mapping[str, Any], context: ToolContext) -> ToolOutput:
        from base_harness.tools.builtin.common.discoveries import discovery_arguments_problem

        problem = discovery_arguments_problem(dict(arguments), context.evidence_ids)
        if problem:
            return ToolOutput(problem, is_error=True)
        source = arguments["source_call_id"]
        if len(source) > MAX_SOURCE_CALL_ID_CHARS or not SAFE_TOKEN.fullmatch(source):
            return ToolOutput(REFUSAL_SOURCE, is_error=True)
        worker = context.run_id  # the worker loop's run ID, bound to the engine run by the host
        store = self._policy._store
        binding = store.get_worker_binding(worker) if worker else None
        if binding is None or binding[0] != self._policy.run_id:
            # A worker without a host binding is never treated as a run ID.
            return ToolOutput(REFUSAL_UNBOUND, is_error=True)
        kind, value = arguments["kind"], arguments["value"]
        note = arguments.get("note", "")
        identifier = discovery_id(kind, value)
        with self._lock:
            if self._policy.closed:
                return ToolOutput(REFUSAL_UNBOUND, is_error=True)
            own = self._records.setdefault(worker, {})
            earlier = own.get(identifier)
            if earlier is not None:
                if (earlier.note, earlier.source_call_id) == (note, source):
                    return ToolOutput(earlier.reply)
                return ToolOutput(REFUSAL_CHANGED, is_error=True)
            if len(own) >= MAX_WORKER_DISCOVERIES:
                return ToolOutput(REFUSAL_LIMIT, is_error=True)
        record = Discovery(
            discovery_id=identifier, kind=kind, value=value, source_intent_id=binding[1],
            source_worker_run_id=worker, source_call_id=source, note=note,
        )
        decision = self._policy.decide(record)
        if decision.outcome is Outcome.WITHHELD:
            return ToolOutput(REFUSAL_BY_REASON[decision.reason], is_error=True)
        reply = f"discovery recorded: {identifier}"
        with self._lock:
            if self._policy.closed:
                return ToolOutput(REFUSAL_UNBOUND, is_error=True)
            own = self._records.setdefault(worker, {})
            earlier = own.get(identifier)
            if earlier is not None:  # a concurrent call of the same worker won the race
                same = (earlier.note, earlier.source_call_id) == (note, source)
                return ToolOutput(earlier.reply) if same else ToolOutput(
                    REFUSAL_CHANGED, is_error=True
                )
            if len(own) >= MAX_WORKER_DISCOVERIES:
                return ToolOutput(REFUSAL_LIMIT, is_error=True)
            own[identifier] = LedgerRecord(
                identifier, kind, value, note, source, binding[1], reply
            )
        return ToolOutput(reply)

    def take(self, worker_run_id: str) -> tuple[LedgerRecord, ...]:
        """The worker's records in call order; its entry is dropped."""
        with self._lock:
            return tuple((self._records.pop(worker_run_id, None) or {}).values())

    def drop(self, worker_run_id: str) -> None:
        with self._lock:
            self._records.pop(worker_run_id, None)

    def clear(self) -> None:
        with self._lock:
            self._records.clear()


# --------------------------------------------------------------------------- release state


@dataclass(frozen=True, slots=True)
class SealedRelease:
    """The one decision a run publishes at its end (3.3, Seal)."""

    failure: bool
    release: DiscoveryReleaseState
    error: str


@dataclass(frozen=True, slots=True)
class ReleaseCheckpoint:
    """What ENH-06 stores of the release state (J-4, J-6). Never an ID or a text."""

    withdrawals: int
    quiescent: bool
    reason: str


class ReleaseController:
    """The accumulator's release state (3.3, "Release state" and "Refresh and its memory").

    The refresh, the field and every read of it share one lock, the release lock. It is a
    leaf: nothing but the policy is called under it, and `listener` (the engine's emit of
    `discovery_release_changed`) is called only after it was released.
    """

    def __init__(self, policy: DiscoveryReleasePolicy | None) -> None:
        self.policy = policy
        self._lock = Lock()
        # Never None: an engine built without a policy holds a state that releases nothing.
        self._state = DiscoveryReleaseState()
        self._released: frozenset[str] = frozenset()
        self._memory: dict[RecordKey, Decision] = {}
        self._memory_key: tuple[Any, ...] | None = None
        self.sealed: SealedRelease | None = None
        self.snapshot_built = False
        self.listener: Callable[[dict[str, int]], None] | None = None
        # Test seam (C-17): called with the record key of every probe.
        self.probe_spy: Callable[[RecordKey], None] | None = None

    @property
    def state(self) -> DiscoveryReleaseState:
        with self._lock:
            return self.sealed.release if self.sealed is not None else self._state

    def refresh(self, records: Sequence[Discovery]) -> DiscoveryReleaseState:
        """Decide every record whose ID is not yet withheld; apply the ID rule."""
        with self._lock:
            if self.sealed is not None:
                return self.sealed.release
            state, changes = self._refresh_locked(records)
        self._notify(changes)
        return state

    def _notify(self, changes: dict[str, int]) -> None:
        # Outside the release lock, as every event: the listener takes `event_lock`.
        if changes and self.listener is not None:
            with contextlib.suppress(Exception):
                self.listener(changes)

    def _refresh_locked(
        self, records: Sequence[Discovery]
    ) -> tuple[DiscoveryReleaseState, dict[str, int]]:
        current = self._state
        ids = {r.discovery_id for r in records}
        pending = [r for r in records if r.discovery_id not in current.withheld_ids]
        changes: dict[str, int] = {}
        newly: dict[str, str] = {}
        suspended = False
        if not records:
            return current, changes
        policy = self.policy
        try:
            if policy is None:
                raise PolicyClosed("no policy")
            verified = policy.coverage_verified()
            if verified:
                key = policy.coverage_key()
                if key != self._memory_key:
                    self._memory, self._memory_key = {}, key
                for record in pending:
                    if record.discovery_id in newly:
                        continue
                    rkey = record_key(record)
                    decision = self._memory.get(rkey)
                    if decision is None:
                        if self.probe_spy is not None:
                            self.probe_spy(rkey)
                        decision = policy.decide_record(record)
                        if decision.outcome is not Outcome.SUSPENDED:
                            self._memory[rkey] = decision
                    if decision.outcome is Outcome.WITHHELD:
                        newly[record.discovery_id] = decision.reason
                    elif decision.outcome is Outcome.SUSPENDED:
                        suspended = True
            else:
                suspended = True
        except Exception:
            suspended = True
        withheld = current.withheld_ids | frozenset(newly)
        released = frozenset() if suspended else frozenset(ids - withheld)
        withdrawals = current.withdrawals + (1 if self._released - released else 0)
        for reason in newly.values():
            changes[reason] = changes.get(reason, 0) + 1
        if suspended and not current.suspended:
            changes[REASON_COVERAGE] = len(ids - withheld)
        self._state = DiscoveryReleaseState(withheld, suspended, withdrawals)
        self._released = released
        return self._state, changes

    def seal(
        self, records: Sequence[Discovery], *, failed: bool, error: str,
    ) -> SealedRelease:
        """Run one refresh and fix the sealed decision; a second call returns the first."""
        with self._lock:
            if self.sealed is not None:
                return self.sealed
            raised = False
            try:
                state, changes = self._refresh_locked(records)
            except Exception:
                raised = True
                state, changes = replace(self._state, suspended=True), {}
            closed = self.policy is None or self.policy.closed
            failure = failed or raised or closed or (state.suspended and bool(records))
            if failure:
                pool: Sequence[Discovery] = records
            else:
                pool = [r for r in records if r.discovery_id in state.withheld_ids]
            sealed_error = withhold_matching(error, pool) if error else error
            self.sealed = SealedRelease(failure, state, sealed_error)
        self._notify(changes)
        return self.sealed

    def export(self) -> ReleaseCheckpoint:
        with self._lock:
            state = self._state
        if state.suspended:
            return ReleaseCheckpoint(state.withdrawals, False, REASON_COVERAGE)
        if state.withheld_ids:
            return ReleaseCheckpoint(state.withdrawals, False, "withheld_state")
        return ReleaseCheckpoint(state.withdrawals, True, "")

    def restore(self, records: Sequence[Discovery], withdrawals: int) -> None:
        with self._lock:
            if self.snapshot_built:
                raise RuntimeError("a snapshot was already built from this accumulator")
            ids = frozenset(r.discovery_id for r in records)
            self._state = DiscoveryReleaseState(
                withheld_ids=self._state.withheld_ids | ids,
                suspended=False,
                withdrawals=withdrawals + (1 if ids else 0),
            )
            self._released = frozenset()


def export_release_checkpoint(acc: Any) -> ReleaseCheckpoint:
    """J-6: the release state of `acc` for a checkpoint. Never an ID or a text."""
    return acc.release.export()


def restore_release_checkpoint(acc: Any, withdrawals: int) -> None:
    """J-5 step 3: every restored record is withheld before the first snapshot."""
    acc.release.restore(_records_of(acc.summaries), withdrawals)


def _records_of(summaries: Iterable[IntentExecutionSummary]) -> tuple[Discovery, ...]:
    return tuple(record for summary in summaries for record in summary.discoveries)


# --------------------------------------------------------------------------- snapshots


class SnapshotObserver:
    """Installs live snapshots in build order; nothing after the seal (3.3, ordered snapshots).

    `number()` is taken inside the `state_lock` hold that builds a snapshot. `install` drops
    a snapshot whose number is not above the last installed one and calls `on_state` under
    the observer's own lock, as `emit` calls `on_event` under `event_lock`.
    """

    def __init__(self, on_state: Callable[..., None] | None) -> None:
        self._on_state = on_state
        self._lock = Lock()
        self._counter_lock = Lock()
        self._counter = 0
        self._installed = 0
        self._closed = False
        self._last: tuple[Any, ...] | None = None
        self.stale_dropped = 0
        self.late_dropped = 0

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def has_target(self) -> bool:
        return self._on_state is not None

    def close(self) -> None:
        with self._lock:
            self._closed = True

    @property
    def installed_number(self) -> int:
        return self._installed

    def number(self) -> int:
        with self._counter_lock:
            self._counter += 1
            return self._counter

    def install(self, number: int, args: tuple[Any, ...], *, final: bool = False) -> bool:
        with self._lock:
            if self._closed:
                self.late_dropped += 1
                return False
            if number <= self._installed:
                self.stale_dropped += 1
                if final:
                    self._closed = True
                return False
            self._installed = number
            self._last = args
            if final:
                self._closed = True
            if self._on_state is not None:
                self._on_state(*args)
            return True

    def fail(self) -> None:
        """Exception path: install the failure projection of the last installed snapshot."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._last is None or self._on_state is None:
                return
            state, *rest = self._last
            self._on_state(withhold_all_discoveries(state), *rest)


# --------------------------------------------------------------------------- routed items


def routed_item_text(
    record: Discovery, mask: Callable[[str], str],
) -> str | None:
    """The bounded item of a routed worker (3.3): valid JSON of at most 4,096 chars.

    `mask` is the existing prerequisite masking; when it changes one character, no item is
    emitted (the record must be decided again at the next refresh)."""
    item: dict[str, Any] = {
        "kind": record.kind,
        "value": record.value,
        "note": record.note,
        "source_intent_id": record.source_intent_id,
        "source_worker_run_id": record.source_worker_run_id,
        "source_call_id": record.source_call_id,
    }

    def dump(value: Mapping[str, Any]) -> str:
        return json.dumps(value, ensure_ascii=False)

    text = dump(item)
    if len(text) > ROUTED_ITEM_CHARS:
        item = {
            "kind": record.kind, "value": record.value, "note_omitted": True,
            "source_intent_id": record.source_intent_id,
            "source_worker_run_id": record.source_worker_run_id,
            "source_call_id": record.source_call_id,
        }
        text = dump(item)
    if len(text) > ROUTED_ITEM_CHARS:
        def with_value(prefix: str) -> dict[str, Any]:
            return {
                "kind": record.kind, "value": prefix, "value_chars": len(record.value),
                "note_omitted": True,
                "source_intent_id": record.source_intent_id,
                "source_worker_run_id": record.source_worker_run_id,
                "source_call_id": record.source_call_id,
            }

        low, high = 0, len(record.value)
        while low < high:
            middle = (low + high + 1) // 2
            if len(dump(with_value(record.value[:middle]))) <= ROUTED_ITEM_CHARS:
                low = middle
            else:
                high = middle - 1
        text = dump(with_value(record.value[:low]))
        if len(text) > ROUTED_ITEM_CHARS:
            return None
    return text if mask(text) == text else None


# --------------------------------------------------------------------------- display


def display_discovery_arguments(arguments: Any) -> dict[str, str]:
    """The public `TOOL_CALL` record of `record_discovery`: a member of `DISCOVERY_KINDS`
    or `<invalid>`. Built before the executor validates anything, so it checks itself."""
    kind = arguments.get("kind") if isinstance(arguments, Mapping) else None
    return {"kind": kind if isinstance(kind, str) and kind in DISCOVERY_KINDS else INVALID_KIND}


def display_discovery_result(status_ok: bool, content: Any) -> str:
    """The public `TOOL_RESULT` preview: `discovery recorded` or a fixed refusal."""
    if status_ok:
        return DISPLAY_RECORDED
    if isinstance(content, str) and content in REFUSAL_TEXTS:
        return content
    return DISPLAY_REFUSED


# --------------------------------------------------------------------------- planner trace


_TRACE_OUTCOMES = ("achieved", "incomplete")


def _state_mapping(state: Any) -> Mapping[str, Any] | None:
    if state is None:
        return None
    if isinstance(state, Mapping):
        return state
    from base_harness.types import to_jsonable

    try:
        value = to_jsonable(state)
    except Exception:
        return None
    return value if isinstance(value, Mapping) else None


def trace_restricted(public_state: Any) -> bool:
    """Open only when the public state is present, reports no withheld discovery and lists
    the run's decisions.

    The last condition is stricter than RFC 6.2: the manager's exception path publishes a
    receipt whose state holds no decision and no count, so such a state cannot vouch for any
    decision text. A run whose public state has no decision shows its planner turns as the
    closed projection (display only, the fail-closed direction)."""
    state = _state_mapping(public_state)
    if state is None:
        return True
    count = state.get("discovery_withheld_count", 0)
    decisions = state.get("decisions")
    return not (
        isinstance(count, int) and not isinstance(count, bool) and count == 0
        and isinstance(decisions, list | tuple) and len(decisions) > 0
    )


def trace_decision_content(content: str, public_state: Any) -> str:
    """The closed projection of a planner turn's decision text (6.2, the planner trace).

    Five keys and no other: `action` and `proposed_outcome` when they are members of their
    closed sets, `summary` and `stop_reason` only where a public decision shows the same
    string in the same field (else `[withheld]`), `intent_count`. A text that is not a JSON
    object reads `[withheld]`; an empty text stays empty."""
    if content == "":
        return content
    try:
        decision = json.loads(content) if isinstance(content, str) else None
    except (ValueError, RecursionError):
        decision = None
    if not isinstance(decision, Mapping):
        return WITHHELD_TEXT
    state = _state_mapping(public_state) or {}
    raw_decisions = state.get("decisions")
    public = [d for d in raw_decisions if isinstance(d, Mapping)] if isinstance(
        raw_decisions, list | tuple
    ) else []
    summaries = {d.get("summary") for d in public if isinstance(d.get("summary"), str)}
    reasons = {d.get("stop_reason") for d in public if isinstance(d.get("stop_reason"), str)}
    projected: dict[str, Any] = {}
    action = decision.get("action")
    if isinstance(action, str) and action in {a.value for a in PlannerAction}:
        projected["action"] = action
    outcome = decision.get("proposed_outcome")
    if isinstance(outcome, str) and outcome in _TRACE_OUTCOMES:
        projected["proposed_outcome"] = outcome
    if "summary" in decision:
        summary = decision.get("summary")
        projected["summary"] = (
            summary if isinstance(summary, str) and summary in summaries
            and summary != WITHHELD_TEXT else WITHHELD_TEXT
        )
    if "stop_reason" in decision:
        reason = decision.get("stop_reason")
        projected["stop_reason"] = (
            reason if isinstance(reason, str) and reason in reasons
            and reason != WITHHELD_TEXT else WITHHELD_TEXT
        )
    intents = decision.get("intents")
    if isinstance(intents, list):
        projected["intent_count"] = len(intents)
    return json.dumps(projected, ensure_ascii=False)


__all__ = [
    "DISPLAY_RECORDED",
    "INVALID_KIND",
    "RELEASE_REASON_CODES",
    "WITHHELD_TEXT",
    "Decision",
    "DiscoveryLedger",
    "DiscoveryReleasePolicy",
    "Outcome",
    "ReleaseCheckpoint",
    "ReleaseController",
    "SealedRelease",
    "SnapshotObserver",
    "display_discovery_arguments",
    "display_discovery_result",
    "export_release_checkpoint",
    "needles",
    "planner_release_stamp",
    "release_public_state",
    "restore_release_checkpoint",
    "routed_item_text",
    "trace_decision_content",
    "trace_restricted",
    "unreleased_records",
    "withhold_all_discoveries",
    "withhold_matching",
]
