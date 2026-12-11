"""Engine admission and sealing for intent-lineage mode (RFC v6, sections 5.5 and 5.6).

The engine calls this module only through the `lineage_ops` seam (`EngineLineageOps`) and the
`RoundAdmission` object that gate G0 returns. Nothing here runs in legacy mode.

- G0 (`receive_decision`): journals every intent of the accepted decision, classifies own IDs,
  and returns the working decision with the public owner mapping. The submitted owner mapping is
  kept privately in `RoundAdmission.owners`.
- G1 (`admit_round`): verifies the round input, checks refs and renders views for every received
  intent, closes over dependencies and shared permission requests, and reindexes the requests.
- G2 (`RoundAdmission.recheck_batch`, `fence_orphaned_grants`, `mark_dispatched`): before every
  reservation, under a fresh exclusion state, with a per-intent cached epoch.
- `seal_round`: settles the journal and appends every unsealed record-bearing entry atomically.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from base_harness.intent_context import (
    INTENT_ID,
    POLICY_1_ID,
    ExclusionEpoch,
    ExclusionState,
    IntentContextStore,
    LineageContractError,
    LineageFault,
    LineageHandoff,
    LineageRejection,
    LineageRoundInput,
    RejectionCode,
    SkipKind,
    SnapshotFault,
    append_projected,
    build_entry_record,
    check_prior_intent_refs,
    classify_own_id,
    collect_account_states,
    disclose_prior_intent,
    freeze_handoff,
    rebind_handoff,
    rejected_id_placeholder,
    render_worker_view,
    require_round_input,
)
from base_harness.types import CONTEXT_MODE_INTENT_LINEAGE, IntentTask, PlannerDecision

from .permissions import GrantFence, GrantWithdrawal
from .run_state import EntryState

if TYPE_CHECKING:
    from base_harness.protocols import LineageHost

    from .run_state import _RunAccumulator

LINEAGE_UNAVAILABLE = "intent lineage context unavailable: "
_LINEAGE_CODES = frozenset(code.value for code in RejectionCode)
_OWN_ID_CODES = frozenset({
    RejectionCode.ID_MALFORMED, RejectionCode.ID_EXCLUDED, RejectionCode.ID_FINAL,
})

# Wrap accounting of `app._build_worker_user_message` for one lineage block (section 4.4): the
# label line "[prerequisite id=<label>]\n", the fence of label UNTRUSTED_PREREQUISITE around the
# body (two delimiter lines, each naming the boundary) and the "\n\n" that joins blocks. With no
# other prerequisite the section heading "Upstream worker output (unverified):\n" and the "\n\n"
# that joins it to the task are added once instead of the block join.
_PREREQ_LABEL_OPEN = "[prerequisite id="
_PREREQ_LABEL_CLOSE = "]\n"
_PREREQ_FENCE_LABEL = "UNTRUSTED_PREREQUISITE"
_PREREQ_SECTION = "Upstream worker output (unverified):\n"
_BLOCK_JOIN = "\n\n"


def _utf8(text: str) -> int:
    return len(text.encode("utf-8"))


def prerequisite_block_bytes(label: str, body: str, *, boundary_bytes: int = 16) -> int:
    """Bytes one (label, body) block occupies inside the prerequisite section, excluding joins."""
    fence = (
        len("<<<") + _utf8(_PREREQ_FENCE_LABEL) + 1 + boundary_bytes + len(">>>\n")
        + len("\n<<<END_") + _utf8(_PREREQ_FENCE_LABEL) + 1 + boundary_bytes + len(">>>")
    )
    line = _utf8(_PREREQ_LABEL_OPEN) + _utf8(label) + _utf8(_PREREQ_LABEL_CLOSE)
    return line + fence + _utf8(body)


def lineage_wrap_bytes(
    blocks: Sequence[tuple[str, str]], *, beside_existing: bool, boundary_bytes: int = 16,
) -> int:
    """Bytes the lineage blocks add to the worker user message (section 4.4, D-3b).

    `beside_existing`: another prerequisite block is already present, so each lineage block adds
    one block join; otherwise the first one also opens the section."""
    if not blocks:
        return 0
    total = sum(
        _utf8(_BLOCK_JOIN) + prerequisite_block_bytes(label, body, boundary_bytes=boundary_bytes)
        for label, body in blocks
    )
    if not beside_existing:
        total += _utf8(_PREREQ_SECTION)
    return total


def merge_prerequisites(
    existing: Sequence[tuple[str, str]], views: Sequence[tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    """The existing blocks unchanged and first, then the lineage views (section 5.5)."""
    return (*tuple(existing), *tuple(views))


# --------------------------------------------------------------------------- admission objects


@dataclass(frozen=True, slots=True)
class Receipt:
    """One per intent of the accepted decision, created at G0."""

    entry_seq: int
    intent_index: int                           # position in the decision as accepted
    public_id: str                              # the ID when usable, else the placeholder
    code: RejectionCode | None                  # id_malformed | id_excluded | id_final, or None


@dataclass(frozen=True, slots=True)
class CheckedIntent:
    """What G1 or G2 established for one outstanding intent."""

    epoch: ExclusionEpoch                       # epoch of the own-ID check and of every block
    input_binding: str                          # binding of the round input they came from
    blocks: tuple[tuple[str, str], ...]         # rendered prerequisite blocks; () without refs


@dataclass(frozen=True, slots=True)
class GrantedBatch:
    """A committed gate batch: the request tuple presented and, per position, the ORIGINAL index."""

    requests: tuple[Mapping[str, Any], ...]
    original_indexes: tuple[int | None, ...]


class RoundAdmission:
    """One per decision, created at G0, used on the engine thread until the round ends."""

    def __init__(
        self, *, run_id: str, round_index: int, receipts: tuple[Receipt, ...],
        tasks: Mapping[str, IntentTask], owners: Mapping[int, tuple[str, ...]],
        requests: tuple[Mapping[str, Any], ...], round_input: LineageRoundInput,
        handoff: LineageHandoff, store: IntentContextStore | None = None,
        origins: Sequence[str] = (), context_mode: str = CONTEXT_MODE_INTENT_LINEAGE,
        policy_id: str = POLICY_1_ID, rejected_seeds: Iterable[str] = (),
    ) -> None:
        self.run_id = run_id
        self.round_index = round_index
        self.context_mode = context_mode
        self.policy_id = policy_id
        self.receipts = receipts
        # ORIGINAL request index -> owner IDs as submitted; private: never emitted or recorded.
        self.owners: Mapping[int, tuple[str, ...]] = MappingProxyType(
            {int(index): tuple(ids) for index, ids in owners.items()}
        )
        self.requests = tuple(requests)
        self.tasks: dict[str, IntentTask] = dict(tasks)
        self.order: tuple[str, ...] = tuple(self.tasks)
        self.depends: Mapping[str, tuple[str, ...]] = MappingProxyType(
            {identifier: tuple(task.depends_on) for identifier, task in self.tasks.items()}
        )
        self.index_of: dict[str, int] = {}
        self.entry_seq_of: dict[str, int] = {}
        for receipt in receipts:
            if receipt.code is None:
                self.index_of[receipt.public_id] = receipt.intent_index
                self.entry_seq_of[receipt.public_id] = receipt.entry_seq
        self.removed: dict[str, str] = {}
        # Submitted IDs G0 rejected that name no received intent (never a duplicate of a usable
        # receipt): seeds of dependency closure at G1; private, never emitted or recorded.
        self.rejected_seeds: frozenset[str] = frozenset(
            identifier for identifier in rejected_seeds if identifier not in self.tasks
        )
        self.dispatched: set[str] = set()
        self.checked: dict[str, CheckedIntent] = {}
        self.round_input = round_input
        self.handoff = handoff
        self.grants: list[GrantedBatch] = []
        self.fenced: set[int] = set()
        # ORIGINAL index -> position in the batch the gate saw when it was fenced (audit).
        self.fence_positions: dict[int, int] = {}
        # ORIGINAL index of each request position of the decision as reindexed at G1.
        self.current_requests: tuple[int | None, ...] = tuple(range(len(self.requests)))
        self.suppressed: set[str] = set()
        self.gate_epoch: ExclusionEpoch = round_input.exclusion.epoch
        self._store = store
        self._origins = tuple(origins)

    # ----------------------------------------------------------------- bookkeeping

    def placeholder(self, intent_id: str) -> str:
        return rejected_id_placeholder(self.round_index, self.entry_seq_of[intent_id])

    def public_id(self, intent_id: str) -> str:
        return self.placeholder(intent_id) if intent_id in self.suppressed else intent_id

    def lineage_removed(self) -> frozenset[str]:
        return frozenset(
            identifier for identifier, cause in self.removed.items() if cause in _LINEAGE_CODES
        )

    def outstanding(self) -> tuple[str, ...]:
        return tuple(
            identifier for identifier in self.order
            if identifier not in self.removed and identifier not in self.dispatched
        )

    def note_removed(self, ids: Iterable[str], cause: str) -> None:
        """Non-lineage removals: seeds of knowledge, not of propagation."""
        for identifier in ids:
            if identifier in self.tasks and identifier not in self.removed:
                self.removed[identifier] = cause

    def note_granted(
        self, requests: tuple[Mapping[str, Any], ...], original_indexes: tuple[int | None, ...],
    ) -> None:
        if len(requests) != len(original_indexes):
            raise LineageContractError("one original index per granted request")
        self.grants.append(GrantedBatch(tuple(requests), tuple(original_indexes)))

    def original_index(self, position: int) -> int | None:
        """ORIGINAL index of a request position of the reindexed (post-G1) decision."""
        if 0 <= position < len(self.current_requests):
            return self.current_requests[position]
        return None

    def internal_id(self, rejection: LineageRejection) -> str:
        """The received ID a rejection is about (its public ID may be the placeholder)."""
        if rejection.intent_id in self.tasks:
            return rejection.intent_id
        identifier = self._id_at(rejection.intent_index)
        if identifier is None:
            raise LineageContractError("a rejection of no received intent")
        return identifier

    def _id_at(self, intent_index: int) -> str | None:
        for identifier, index in self.index_of.items():
            if index == intent_index:
                return identifier
        return None

    def _tainted_request(self, intent_id: str, lineage: frozenset[str]) -> bool:
        for owners in self.owners.values():
            if intent_id not in owners:
                continue
            if any(
                owner != intent_id and (owner in lineage or owner not in self.tasks)
                for owner in owners
            ):
                return True
        return False

    def reject(
        self, rejections: Iterable[LineageRejection], *, stage: str = "g1",
    ) -> tuple[LineageRejection, ...]:
        """Closure rule LA: add the given intents with their first code, then repeat until
        stable over every intent that is not yet dispatched and not already removed."""
        added: list[LineageRejection] = []
        for rejection in rejections:
            key = (
                rejection.intent_id if rejection.intent_id in self.tasks
                else self._id_at(rejection.intent_index)
            )
            if key is None or key in self.removed or key in self.dispatched:
                continue
            self.removed[key] = rejection.codes[0][1].value
            added.append(rejection)
        while True:
            lineage = self.lineage_removed()
            new: list[LineageRejection] = []
            for identifier in self.order:
                if identifier in self.removed or identifier in self.dispatched:
                    continue
                if any(
                    dep in lineage or dep in self.rejected_seeds
                    for dep in self.depends[identifier]
                ):
                    code = RejectionCode.DEPENDENCY_REJECTED
                elif self._tainted_request(identifier, lineage):
                    code = RejectionCode.SHARED_PERMISSION_REJECTED
                else:
                    continue
                self.removed[identifier] = code.value
                new.append(LineageRejection(
                    self.index_of[identifier], identifier, stage, ((-1, code),),
                ))
                lineage = self.lineage_removed()
            if not new:
                break
            added.extend(new)
        return tuple(added)

    # ----------------------------------------------------------------- checks

    def _verify(self) -> LineageRoundInput:
        return require_round_input(
            self.round_input, self.handoff, expected_run_id=self.run_id,
            round_index=self.round_index, expected_policy_id=self.policy_id,
        )

    def _render(self, task: IntentTask) -> tuple[tuple[str, str], ...]:
        blocks: list[tuple[str, str]] = []
        for ref in task.prior_intent_refs:
            disclosure = disclose_prior_intent(
                self.round_input, self.handoff, expected_run_id=self.run_id,
                consumer_round_index=self.round_index, expected_policy_id=self.policy_id,
                producer_intent_id=ref, consumer_profile=task.profile_id,
                consumer_has_private_inputs=bool(task.inputs),
            )
            if disclosure.view is None:
                raise LineageContractError("a checked ref has no view")
            rendered = render_worker_view(disclosure.view)
            if not isinstance(rendered, tuple):
                raise LineageContractError("a checked view does not fit")
            blocks.append(rendered)
        return tuple(blocks)

    def check(self, intent_id: str) -> tuple[tuple[int, RejectionCode], ...]:
        """Own-ID exclusion, depends_on pattern, refs and views of one received intent under the
        current round input; caches the result with its epoch. Lets LineageFault propagate."""
        verified = self._verify()
        task = self.tasks[intent_id]
        codes: tuple[tuple[int, RejectionCode], ...]
        if verified.exclusion.excluded_identifier(intent_id):
            codes = ((-1, RejectionCode.ID_EXCLUDED),)
        elif any(
            not isinstance(dep, str) or not INTENT_ID.match(dep) for dep in task.depends_on
        ):
            codes = ((-1, RejectionCode.ID_MALFORMED),)
        else:
            codes = check_prior_intent_refs(
                context_mode=self.context_mode, round_input=self.round_input,
                handoff=self.handoff, expected_run_id=self.run_id, round_index=self.round_index,
                expected_policy_id=self.policy_id, intent_id=intent_id,
                refs=task.prior_intent_refs, round_intent_ids=frozenset(self.order),
                consumer_profile=task.profile_id,
                consumer_has_private_inputs=bool(task.inputs),
            )
        blocks = () if codes else self._render(task)
        self.checked[intent_id] = CheckedIntent(
            verified.exclusion.epoch, verified.binding, blocks,
        )
        return codes

    def _rejection(
        self, intent_id: str, codes: tuple[tuple[int, RejectionCode], ...], stage: str,
    ) -> LineageRejection:
        if codes[0][1] is RejectionCode.ID_EXCLUDED:
            # A received ID was usable at G0, so excluded here (G1 or G2) is newly excluded: from
            # now on public outputs use the placeholder; receipt and attempt stay internal.
            self.suppressed.add(intent_id)
        return LineageRejection(
            self.index_of[intent_id], self.public_id(intent_id), stage, codes,
        )

    def _reissue(self, state: ExclusionState, host: LineageHost) -> None:
        if self._store is None:
            raise LineageFault(SnapshotFault.MISSING)
        accounts = collect_account_states(
            host, self.run_id, self.round_index, self._origins, state,
        )
        reissued = self._store.issue_round_input(
            for_round=self.round_index, exclusion=state, accounts=accounts,
        )
        self.handoff = rebind_handoff(self.handoff, reissued, exclusion=state)
        self.round_input = reissued

    def recheck_batch(
        self, items: tuple[IntentTask, ...], host: LineageHost,
    ) -> tuple[tuple[IntentTask, ...], tuple[LineageRejection, ...]]:
        """G2 step 2: a fresh state; on an epoch advance revalidate everything outstanding; then
        revalidate every batch item whose cached epoch differs. Lets LineageFault propagate."""
        state = host.exclusion_state(self.run_id)
        if not isinstance(state, ExclusionState) or state.run_id != self.run_id:
            raise LineageFault(SnapshotFault.EXCLUSION)
        failures: list[LineageRejection] = []
        if state.epoch != self.round_input.exclusion.epoch:
            self._reissue(state, host)
            for identifier in self.outstanding():
                codes = self.check(identifier)
                if codes:
                    failures.append(self._rejection(identifier, codes, "g2"))
        for item in items:
            if item.id in self.removed or item.id not in self.tasks:
                continue
            if any(rejection.intent_index == self.index_of[item.id] for rejection in failures):
                continue
            cached = self.checked.get(item.id)
            if cached is None or cached.epoch != state.epoch:
                codes = self.check(item.id)
                if codes:
                    failures.append(self._rejection(item.id, codes, "g2"))
        self.gate_epoch = state.epoch
        added = self.reject(failures, stage="g2")
        kept = tuple(item for item in items if item.id not in self.removed)
        return kept, added

    def _fence(
        self, fence: GrantFence, eligible: Iterable[int],
    ) -> tuple[tuple[int, GrantWithdrawal], ...]:
        out: list[tuple[int, GrantWithdrawal]] = []
        for index in sorted(set(eligible)):
            batch = next(
                (item for item in reversed(self.grants) if index in item.original_indexes), None,
            )
            if batch is None or index in self.fenced:
                continue
            position = batch.original_indexes.index(index)
            withdrawal = fence(batch.requests, position)
            if not isinstance(withdrawal, GrantWithdrawal):
                raise LineageContractError("a grant fence returns a GrantWithdrawal")
            self.fenced.add(index)
            self.fence_positions[index] = position
            out.append((index, withdrawal))
        return tuple(out)

    def fence_orphaned_grants(
        self, fence: GrantFence | None,
    ) -> tuple[tuple[int, GrantWithdrawal], ...]:
        """G2 step 3: withdraw every committed grant whose owners are all removed, none
        dispatched, and at least one removed for a lineage code."""
        if fence is None:
            return ()
        lineage = self.lineage_removed()
        granted = {
            index for batch in self.grants for index in batch.original_indexes
            if index is not None
        }
        eligible = [
            index for index in granted
            if index not in self.fenced
            and (owners := self.owners.get(index, ()))
            and all(owner in self.removed for owner in owners)
            and not any(owner in self.dispatched for owner in owners)
            and any(owner in lineage for owner in owners)
        ]
        return self._fence(fence, eligible)

    def fence_grants_of(
        self, fence: GrantFence | None, ids: Iterable[str],
    ) -> tuple[tuple[int, GrantWithdrawal], ...]:
        """Withdraw every committed grant that one of `ids` owns, whose owners are all removed
        and none dispatched: the engine refused those intents after the permission gate (ENH-01:
        a retry the budget fit clamped back to its source's), for a cause that is not a lineage
        code, so `fence_orphaned_grants` would leave the grant live."""
        if fence is None:
            return ()
        targets = frozenset(ids)
        granted = {
            index for batch in self.grants for index in batch.original_indexes
            if index is not None
        }
        eligible = [
            index for index in granted
            if index not in self.fenced
            and (owners := self.owners.get(index, ()))
            and all(owner in self.removed for owner in owners)
            and not any(owner in self.dispatched for owner in owners)
            and any(owner in targets for owner in owners)
        ]
        return self._fence(fence, eligible)

    def fence_on_fault(
        self, fence: GrantFence | None,
    ) -> tuple[tuple[int, GrantWithdrawal], ...]:
        """On a LineageFault at G1 or G2: every committed grant with no dispatched owner."""
        if fence is None:
            return ()
        granted = {
            index for batch in self.grants for index in batch.original_indexes
            if index is not None
        }
        eligible = [
            index for index in granted
            if index not in self.fenced
            and not any(owner in self.dispatched for owner in self.owners.get(index, ()))
        ]
        return self._fence(fence, eligible)

    def mark_dispatched(self, ids: Iterable[str], epoch: ExclusionEpoch) -> None:
        """Refuses (LineageFault(EXCLUSION)) any ID whose cached epoch differs from `epoch`."""
        identifiers = tuple(ids)
        for identifier in identifiers:
            cached = self.checked.get(identifier)
            if cached is None or cached.epoch != epoch:
                raise LineageFault(SnapshotFault.EXCLUSION)
        self.dispatched.update(identifiers)

    def blocks(self, intent_id: str) -> tuple[tuple[str, str], ...]:
        cached = self.checked.get(intent_id)
        return cached.blocks if cached is not None else ()


# --------------------------------------------------------------------------- G0 / G1


def receive_decision(
    decision: PlannerDecision, *, round_index: int, round_input: LineageRoundInput,
    handoff: LineageHandoff, final_ids: frozenset[str], acc: _RunAccumulator,
    store: IntentContextStore | None = None, origins: Sequence[str] = (),
) -> tuple[PlannerDecision, RoundAdmission]:
    """G0: journal every intent, classify own IDs, build the working decision. Never faults."""
    received: dict[str, IntentTask] = {}
    receipts: list[Receipt] = []
    rejected_owner: dict[str, str] = {}
    for index, task in enumerate(decision.intents):
        identifier = task.id
        code = classify_own_id(identifier, exclusion=round_input.exclusion, final_ids=final_ids)
        if code is None and identifier in received:
            code = RejectionCode.ID_MALFORMED
        if code is None:
            entry = acc.note_received(task, round_index)
            received[identifier] = task
            receipts.append(Receipt(entry.entry_seq, index, identifier, None))
        else:
            entry = acc.note_rejected_id(index, round_index, code)
            receipts.append(Receipt(entry.entry_seq, index, entry.intent_id, code))
            if isinstance(identifier, str):
                rejected_owner.setdefault(identifier, entry.intent_id)
    def public_owner(owner: object, request_index: int, position: int) -> str:
        # A constant plus host integers: never a submitted string that is not a received ID.
        if isinstance(owner, str) and owner in received:
            return owner
        if isinstance(owner, str) and owner in rejected_owner:
            return rejected_owner[owner]
        return f"lineage:r{round_index}:q{request_index}:o{position}"

    public: dict[int, tuple[str, ...]] = {
        request_index: tuple(
            public_owner(owner, request_index, position) for position, owner in enumerate(owners)
        )
        for request_index, owners in decision.permission_intents.items()
    }
    admission = RoundAdmission(
        run_id=round_input.run_id, round_index=round_index, receipts=tuple(receipts),
        tasks=received, owners=decision.permission_intents,
        requests=tuple(decision.permission_requests), round_input=round_input, handoff=handoff,
        store=store, origins=origins, rejected_seeds=rejected_owner,
    )
    working = replace(decision, intents=tuple(received.values()), permission_intents=public)
    return working, admission


def _map_requests(
    original: tuple[Mapping[str, Any], ...], current: Sequence[Mapping[str, Any]],
) -> list[int | None]:
    """ORIGINAL index of each current request, by object identity over an ordered subset."""
    out: list[int | None] = []
    cursor = 0
    for request in current:
        found = None
        for index in range(cursor, len(original)):
            if original[index] is request:
                found = index
                cursor = index + 1
                break
        out.append(found)
    return out


def admit_round(
    decision: PlannerDecision, admission: RoundAdmission, *, context_mode: str,
    expected_run_id: str, round_index: int,
) -> tuple[PlannerDecision, tuple[LineageRejection, ...]]:
    """G1: verify, check refs and render views for every received intent, close, reindex."""
    if not isinstance(admission, RoundAdmission):
        raise LineageFault(SnapshotFault.MISSING)
    if (admission.run_id, admission.round_index) != (expected_run_id, round_index):
        raise LineageFault(
            SnapshotFault.FOREIGN_RUN if admission.run_id != expected_run_id
            else SnapshotFault.WRONG_ROUND
        )
    admission.context_mode = context_mode
    admission._verify()
    present = {task.id for task in decision.intents}
    admission.note_removed(
        [identifier for identifier in admission.order if identifier not in present], "gate",
    )
    failures: list[LineageRejection] = []
    for identifier in admission.order:
        if identifier in admission.removed:
            continue
        codes = admission.check(identifier)
        if codes:
            failures.append(admission._rejection(identifier, codes, "g1"))
    # A request with an owner that is not a received intent counts as having a rejected owner;
    # the closure over admission.owners handles it (never decision.permission_intents).
    added = admission.reject(failures, stage="g1")
    lineage = admission.lineage_removed()
    origins = _map_requests(admission.requests, decision.permission_requests)
    requests: list[Mapping[str, Any]] = []
    mapping: dict[int, tuple[str, ...]] = {}
    current: list[int | None] = []
    for position, request in enumerate(decision.permission_requests):
        original = origins[position]
        owners = admission.owners.get(original, ()) if original is not None else ()
        if any(owner in lineage or owner not in admission.tasks for owner in owners):
            continue
        kept_owners = decision.permission_intents.get(position)
        if kept_owners is not None:
            mapping[len(requests)] = tuple(kept_owners)
        requests.append(request)
        current.append(original)
    admission.current_requests = tuple(current)
    admitted = replace(
        decision,
        intents=tuple(task for task in decision.intents if task.id not in admission.removed),
        permission_requests=tuple(requests),
        permission_intents=mapping,
    )
    return admitted, added


# --------------------------------------------------------------------------- seal / issue


def seal_round(
    store: IntentContextStore, acc: _RunAccumulator, *, through_round: int,
    host: LineageHost, known_secrets: tuple[str, ...], cancelled: bool,
) -> int:
    """Section 5.6: settle, read one state, build unsealed entries under it, append atomically."""
    acc.settle(through_round, cancelled)
    state = host.exclusion_state(acc.run_id)
    assurance = acc.assurance_policy is not None
    batch = []
    for entry in acc.lineage_entries(through_round):
        if entry.state is EntryState.REJECTED_ID:
            continue
        if entry.state not in (EntryState.EXECUTED, EntryState.SKIPPED):
            raise LineageContractError("an entry of a sealed round is not terminal")
        summary = (
            acc.summaries[entry.summary_index]
            if entry.state is EntryState.EXECUTED and entry.summary_index >= 0 else None
        )
        if entry.state is EntryState.EXECUTED and summary is None:
            raise LineageContractError("an executed entry has no summary")
        worker = summary.worker_run_id if summary is not None else ""
        if store.check_identity(
            entry.round_index, entry.entry_seq, intent_id=entry.intent_id,
            attempt=entry.attempt, worker_run_id=worker, skip_kind=entry.skip_kind,
        ):
            continue
        if entry.task is None:
            raise LineageContractError("a record-bearing entry has no task")
        artifact = None
        vulnerabilities: tuple[Any, ...] = ()
        if summary is not None:
            candidate = acc.worker_artifacts.get(entry.intent_id)
            if candidate is not None and candidate.worker_run_id == worker:
                artifact = candidate
            vulnerabilities = tuple(
                item for item in acc.vulnerabilities
                if item.intent_id == entry.intent_id and item.worker_run_id == worker
            )
        batch.append(build_entry_record(
            root_run_id=acc.run_id, round_index=entry.round_index, entry_seq=entry.entry_seq,
            attempt=entry.attempt, task=entry.task, skip_kind=entry.skip_kind,
            reason_code=entry.reason_code, summary=summary, artifact=artifact,
            vulnerabilities=vulnerabilities, assurance_policy_present=assurance,
            known_secrets=known_secrets,
        ))
    return append_projected(store, batch, state)


def issue_round(
    store: IntentContextStore, acc: _RunAccumulator, *, round_index: int, host: LineageHost,
    origins: Sequence[str],
) -> tuple[LineageRoundInput, LineageHandoff]:
    """Read a fresh state, the account rows under it, issue the input and freeze the handoff
    with the membership derived from the journal itself, never from the issued input."""
    state = host.exclusion_state(acc.run_id)
    accounts = collect_account_states(host, acc.run_id, round_index, origins, state)
    round_input = store.issue_round_input(
        for_round=round_index, exclusion=state, accounts=accounts,
    )
    handoff = freeze_handoff(
        round_input, run_id=acc.run_id, round_index=round_index, policy_id=POLICY_1_ID,
        assurance_policy_present=acc.assurance_policy is not None,
        journal_membership=acc.lineage_membership(round_index - 1), exclusion=state,
    )
    return round_input, handoff


class EngineLineageOps:
    """The production `LineageOps` (protocols.LineageOps). `journal` is the run accumulator."""

    def seal_round(
        self, store: IntentContextStore, journal: Any, *, through_round: int,
        host: LineageHost, known_secrets: tuple[str, ...], cancelled: bool,
    ) -> int:
        return seal_round(
            store, journal, through_round=through_round, host=host,
            known_secrets=known_secrets, cancelled=cancelled,
        )

    def issue_round(
        self, store: IntentContextStore, journal: Any, *, round_index: int, host: LineageHost,
        origins: Sequence[str],
    ) -> tuple[LineageRoundInput, LineageHandoff]:
        return issue_round(store, journal, round_index=round_index, host=host, origins=origins)

    def receive_decision(
        self, decision: PlannerDecision, *, round_index: int, round_input: LineageRoundInput,
        handoff: LineageHandoff, final_ids: frozenset[str], journal: Any,
        store: IntentContextStore | None = None, origins: Sequence[str] = (),
    ) -> tuple[PlannerDecision, RoundAdmission]:
        return receive_decision(
            decision, round_index=round_index, round_input=round_input, handoff=handoff,
            final_ids=final_ids, acc=journal, store=store, origins=origins,
        )

    def admit_round(
        self, decision: PlannerDecision, admission: Any, *, context_mode: str,
        expected_run_id: str, round_index: int,
    ) -> tuple[PlannerDecision, tuple[LineageRejection, ...]]:
        return admit_round(
            decision, admission, context_mode=context_mode, expected_run_id=expected_run_id,
            round_index=round_index,
        )


LINEAGE_OPS = EngineLineageOps()


def fault_name(exc: BaseException) -> str:
    """The fault a lineage failure reports: the actual `SnapshotFault`, never `missing` for a
    present input. A conflict of sealed identity scalars is a membership fault."""
    if isinstance(exc, LineageFault):
        return exc.fault.value
    return SnapshotFault.MEMBERSHIP.value


def is_own_id_code(code: RejectionCode) -> bool:
    return code in _OWN_ID_CODES


__all__ = [
    "LINEAGE_OPS",
    "LINEAGE_UNAVAILABLE",
    "CheckedIntent",
    "EngineLineageOps",
    "GrantedBatch",
    "Receipt",
    "RoundAdmission",
    "SkipKind",
    "admit_round",
    "fault_name",
    "is_own_id_code",
    "issue_round",
    "lineage_wrap_bytes",
    "merge_prerequisites",
    "prerequisite_block_bytes",
    "receive_decision",
    "seal_round",
]
