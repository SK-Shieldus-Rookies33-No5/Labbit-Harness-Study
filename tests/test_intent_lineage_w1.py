"""Wave 1 contracts of the intent-lineage RFC v6 (T1-1 to T1-16, section 10).

Expected values come from the RFC (constants, enum strings, the literal wire lines of section
6.7 pinned by SHA-256) or from inputs fixed in tests/lineage_fakes.py. Legacy bytes come from
files recorded on a clean 298520b tree (entry gate). Every rejection case is paired with an
allow case so an always-reject implementation fails. Scripted inputs only: nothing here is a
provider or live-target verification.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import json
import time
from dataclasses import replace
from pathlib import Path

import httpx
import lineage_fakes as fx
import lineage_wire_reference as ref
import pytest

from base_harness import intent_context as ic
from base_harness.auth_contract import AuthContextError
from base_harness.intent_context import (
    MAX_WORKER_VIEW_BYTES,
    MIN_VIEW_MAX_BYTES,
    POLICY_1,
    POLICY_1_ID,
    SHARING_PROFILES,
    AccountStates,
    DataClass,
    DisclosurePolicy,
    DisclosureRule,
    EdgeKind,
    ExclusionEpoch,
    ExclusionState,
    IntentContextConflict,
    IntentContextSnapshot,
    IntentContextStore,
    LineageContractError,
    LineageFault,
    LineageHandoff,
    LineageRejection,
    LineageRoundInput,
    OutcomeFact,
    PointerOmission,
    PriorIntentDisclosure,
    ReferenceKind,
    RejectionCode,
    RoundMembership,
    SkipKind,
    SnapshotFault,
    Visibility,
    WorkerPriorIntentView,
    build_entry_record,
    build_private_record,
    check_prior_intent_refs,
    classify_own_id,
    collect_account_states,
    disclose_prior_intent,
    freeze_handoff,
    rebind_handoff,
    render_worker_view,
    verify_round_input,
)
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_LEGACY,
    Discovery,
    Finding,
    IntentExecutionSummary,
    IntentTask,
    RunConstraints,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    to_jsonable,
)

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "base_harness"
RUN = fx.RUN_ID
LINEAGE = CONTEXT_MODE_INTENT_LINEAGE


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _disclose(round_input, handoff, producer, consumer="general", *, private=False,
              policy_id=POLICY_1_ID):
    return disclose_prior_intent(
        round_input, handoff, expected_run_id=RUN, consumer_round_index=round_input.round_index,
        expected_policy_id=policy_id, producer_intent_id=producer, consumer_profile=consumer,
        consumer_has_private_inputs=private,
    )


def _refs(round_input, handoff, refs, *, intent_id="c1", mode=LINEAGE, round_ids=frozenset(),
          consumer="general", private=False, round_index=None, policy_id=POLICY_1_ID):
    return check_prior_intent_refs(
        context_mode=mode, round_input=round_input, handoff=handoff, expected_run_id=RUN,
        round_index=round_index if round_index is not None else (
            round_input.round_index if round_input is not None else 6
        ),
        expected_policy_id=policy_id, intent_id=intent_id, refs=refs, round_intent_ids=round_ids,
        consumer_profile=consumer, consumer_has_private_inputs=private,
    )


def _round6(**kw):
    return fx.issue(fx.round6_records(), for_round=6, **kw)


def _emitted(round_input, handoff=None, producers=()) -> str:
    """Everything lineage-owned a planner or worker could see for this input."""
    seg = ref.segment(round_input, decide=True, required_work=fx.SPEC.required_work,
                      open_work=frozenset({"login_and_list"}))
    parts = [ref.dumps(seg)]
    for producer in producers:
        disclosure = _disclose(round_input, handoff, producer)
        if disclosure.view is not None:
            parts.append(render_worker_view(disclosure.view)[1])
    return "\n".join(parts)


# =========================================================================== T1-1


_DATACLASSES = [
    obj for _, obj in inspect.getmembers(ic, inspect.isclass)
    if dataclasses.is_dataclass(obj) and obj.__module__ == ic.__name__
    and not obj.__name__.startswith("_")
]
_ALLOWED = (str, int, bool, type(None), tuple, frozenset)


def _walk(value, seen=None):
    if isinstance(value, ExclusionState):
        return
    if dataclasses.is_dataclass(value):
        assert type(value).__dataclass_params__.frozen, type(value)
        for field in dataclasses.fields(value):
            _walk(getattr(value, field.name))
        return
    assert isinstance(value, _ALLOWED), (type(value), value)
    if isinstance(value, (tuple, frozenset)):
        for item in value:
            _walk(item)


def test_t1_1_every_dataclass_is_frozen_with_slots_and_deeply_immutable():
    assert {cls.__name__ for cls in _DATACLASSES} == {
        "OwnedPointer", "OutcomeFact", "LineageEdge", "PointerOmission", "IntentCompactCard",
        "IntentContextRecord", "DisclosureRule", "DisclosurePolicy", "WorkerPriorIntentView",
        "PriorIntentDisclosure", "LineageRejection", "ExclusionEpoch", "RoundMembership",
        "IntentContextSnapshot", "AccountStateRow", "AccountStates", "LineageRoundInput",
        "LineageHandoff",
    }
    for cls in _DATACLASSES:
        assert cls.__dataclass_params__.frozen, cls
        assert "__slots__" in cls.__dict__, cls
    round_input, handoff, _, _ = _round6(
        host=fx.FakeLineageHost(accounts=[(fx.ORIGIN, "alice", "lease_fresh")]),
        read_accounts=True,
    )
    disclosure = _disclose(round_input, handoff, "r5_params_notices")
    rejection = LineageRejection(0, "lineage:r6:i0", "g0", ((-1, RejectionCode.ID_MALFORMED),))
    for value in (round_input, handoff, disclosure, rejection, POLICY_1, fx.wide_scan_record()):
        _walk(value)
    record = round_input.snapshot.records[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.intent_id = "x"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        round_input.exclusion.run_id = "x"  # type: ignore[misc]
    assert not hasattr(ExclusionState, "__eq__") or ExclusionState.__eq__ is object.__eq__


# =========================================================================== T1-1b


def _canonical():
    round_input, handoff, store, host = _round6(
        host=fx.FakeLineageHost(accounts=[(fx.ORIGIN, "alice", "lease_fresh")]),
        read_accounts=True,
    )
    return round_input, handoff, round_input.snapshot.records[1]


def _bad_cases():
    round_input, handoff, record = _canonical()
    card = record.card
    snap = round_input.snapshot
    fact = record.outcomes[0]
    view = _disclose(round_input, handoff, "r5_params_notices").view

    def rebuild_input(**changes):
        fields = {f.name: getattr(round_input, f.name) for f in dataclasses.fields(round_input)}
        fields.update(changes)
        return lambda: LineageRoundInput(**fields)

    def rebuild_snapshot(**changes):
        fields = {f.name: getattr(snap, f.name) for f in dataclasses.fields(snap)}
        fields.update(changes)
        return lambda: IntentContextSnapshot(**fields)

    def rebuild_handoff(**changes):
        fields = {f.name: getattr(handoff, f.name) for f in dataclasses.fields(handoff)}
        fields.update(changes)
        return lambda: LineageHandoff(**fields)

    flipped = rebuild_input(assurance_policy_present=False)
    good_partial_rules = {
        DisclosureRule("general", "general", DataClass.IDENTITY, name)
        for name in ic.CLASS_FIELDS[DataClass.IDENTITY]
    }
    cases = {
        "list_for_tuple": lambda: replace(record, edges=list(record.edges)),
        "unknown_enum": lambda: replace(card, visibility="shareable"),
        "id_newline": lambda: replace(card, intent_id="r5_params_notices\n"),
        "over_cap_label": lambda: replace(card, label="x" * 241),
        "bool_count": lambda: replace(card, txn_count=True),
        "count_too_large": lambda: replace(card, txn_count=10_000_000),
        "card_record_mismatch": lambda: replace(record, attempt=2),
        "card_record_id_mismatch": lambda: replace(record, intent_id="other"),
        "bad_verdict": lambda: replace(fact, verdict="MAYBE"),
        "bad_tier": lambda: replace(fact, assurance_tier="judge_says"),
        "disclosure_both": lambda: PriorIntentDisclosure(
            "r5_params_notices", snap.snapshot_id, RejectionCode.UNKNOWN, view),
        "disclosure_neither": lambda: PriorIntentDisclosure(
            "r5_params_notices", snap.snapshot_id, None, None),
        "view_none_mismatch": lambda: replace(view, outcomes=None),
        "view_extra_kind": lambda: replace(
            view, granted=("identity", "outcome", "pointer:transaction"),
        ),
        "partial_class": lambda: DisclosurePolicy(
            ic.POLICY_VERSION, frozenset(list(good_partial_rules)[:3])),
        "prose_rule": lambda: DisclosureRule("general", "general", DataClass.PROSE, "label"),
        "tampered_record": rebuild_snapshot(records=(
            snap.records[0], replace(record, detail_text="tampered"), snap.records[2])),
        "wrong_snapshot_id": rebuild_snapshot(snapshot_id="0" * 64),
        "record_of_other_root": rebuild_snapshot(records=(
            replace(snap.records[0], root_run_id="other-run"), *snap.records[1:])),
        "record_of_for_round": rebuild_snapshot(for_round=5),
        "wrong_binding": rebuild_input(binding="0" * 64),
        "membership_mismatch": rebuild_input(membership=RoundMembership(
            round_input.membership.executed[:1], round_input.membership.skipped)),
        "accounts_other_run": rebuild_input(accounts=AccountStates("run-b", 6, (), 0, 0)),
        "accounts_other_round": rebuild_input(accounts=AccountStates(RUN, 5, (), 0, 0)),
        "policy_id_mismatch": rebuild_input(policy_id=fx.identity_only_policy().policy_id),
        "epoch_mismatch": rebuild_input(exclusion=ExclusionState(
            RUN, ExclusionEpoch(9, 0, True), frozenset(), lambda text: False)),
        "no_policy_with_outcomes": flipped,
        "non_bool_assurance": rebuild_input(assurance_policy_present=1),
        "handoff_list": rebuild_handoff(executed=list(handoff.executed)),
        "handoff_bad_id": rebuild_handoff(executed=(("bad id", "w-1", 1),)),
        "handoff_empty_skip": rebuild_handoff(skipped=(("r5_export", 1, SkipKind.NONE),)),
        "handoff_short_binding": rebuild_handoff(input_binding="abc"),
        "handoff_not_state": rebuild_handoff(exclusion=object()),
    }
    controls = {
        "record": lambda: replace(record),
        "snapshot": rebuild_snapshot(),
        "input": rebuild_input(),
        "handoff": rebuild_handoff(),
        "policy": lambda: DisclosurePolicy(ic.POLICY_VERSION, frozenset(good_partial_rules)),
    }
    return cases, controls


def test_t1_1b_trusted_constructors_reject_each_adversarial_construction():
    cases, controls = _bad_cases()
    for build in controls.values():
        build()  # the canonical instances construct
    for name, build in cases.items():
        with pytest.raises(LineageContractError):
            build()
            pytest.fail(name)


# =========================================================================== T1-2


def _rec(record, **changes):
    card_changes = {k: v for k, v in changes.items() if k in ("intent_id", "attempt")}
    return replace(record, card=replace(record.card, **card_changes), **changes)


def test_t1_2_store_attempts_identity_and_atomicity():
    task = fx._task("x1", "probe", fx.SEARCH)

    def skipped(seq, attempt, kind, round_index=1):
        return ic.build_skipped_record(
            root_run_id=RUN, round_index=round_index, entry_seq=seq, attempt=attempt, task=task,
            skip_kind=kind, reason_code="budget", assurance_policy_present=True)

    epoch = ExclusionEpoch(0, 0, True)
    executed = fx.synthetic_record(2, 0, intent_id="x1", attempt=2)
    store = IntentContextStore(RUN, POLICY_1, True)
    assert store.append_sealed([skipped(0, 1, SkipKind.NOT_ADMITTED)], epoch) == 1
    assert store.append_sealed([executed], epoch) == 1
    state = fx.FakeLineageHost().exclusion_state(RUN)
    snapshot = store.issue_round_input(for_round=3, exclusion=state, accounts=None).snapshot
    assert snapshot.get("x1").attempt == 2
    # Equal scalars: no-op, stored record unchanged.
    assert store.append_sealed([replace(executed, detail_text="changed")], epoch) == 0
    again = store.issue_round_input(for_round=3, exclusion=state, accounts=None).snapshot
    assert again.get("x1").detail_text == executed.detail_text
    # A different worker for a stored identity conflicts.
    with pytest.raises(IntentContextConflict):
        store.append_sealed([replace(executed, worker_run_id="w-other", card=replace(
            executed.card, worker_run_id="w-other"))], epoch)
    # A new attempt after an executed attempt conflicts.
    with pytest.raises(IntentContextConflict):
        store.append_sealed([skipped(0, 3, SkipKind.NOT_ADMITTED, round_index=3)], epoch)
    for kind in (SkipKind.UNSTARTED, SkipKind.NO_ARTIFACT):
        final = IntentContextStore(RUN, POLICY_1, True)
        final.append_sealed([skipped(0, 1, kind)], epoch)
        with pytest.raises(IntentContextConflict):
            final.append_sealed([skipped(0, 2, SkipKind.NOT_ADMITTED, round_index=2)], epoch)
    # Atomic: a batch whose third record conflicts stores nothing.
    batch_store = IntentContextStore(RUN, POLICY_1, True)
    r3, r5, r5x = fx.round6_records()
    with pytest.raises(IntentContextConflict):
        batch_store.append_sealed([r3, r5, replace(r5x, attempt=2, card=replace(
            r5x.card, attempt=2))], epoch)
    assert len(batch_store) == 0
    assert batch_store.append_sealed([r3, r5, r5x], epoch) == 3   # allow control
    assert batch_store.check_identity(5, 0, intent_id="r5_params_notices", attempt=1,
                                      worker_run_id="w-9f0c", skip_kind=SkipKind.NONE)
    assert not batch_store.check_identity(9, 0, intent_id="z", attempt=1, worker_run_id="",
                                          skip_kind=SkipKind.NONE)
    with pytest.raises(IntentContextConflict):
        batch_store.check_identity(5, 0, intent_id="r5_params_notices", attempt=1,
                                   worker_run_id="w-x", skip_kind=SkipKind.NONE)
    with pytest.raises(LineageContractError):
        IntentContextStore("run-b", POLICY_1, True).append_sealed([r3], epoch)
    # Sorting: a record before a stored one conflicts.
    with pytest.raises(IntentContextConflict):
        batch_store.append_sealed([replace(r3, entry_seq=1, intent_id="early", card=replace(
            r3.card, intent_id="early"))], epoch)


# =========================================================================== T1-3


def test_t1_3_snapshot_identity_is_a_function_of_contents_policy_epoch_and_round():
    a, *_ = _round6()
    b, *_ = _round6()
    assert a.snapshot.snapshot_id == b.snapshot.snapshot_id and a.binding == b.binding
    changed = list(fx.round6_records())
    changed[0] = replace(changed[0], detail_text="other", )
    c, *_ = fx.issue(tuple(changed), for_round=6)
    d, *_ = fx.issue(fx.round6_records(), for_round=7)
    e, *_ = _round6(policy=fx.identity_only_policy())
    f, *_ = _round6(host=fx.FakeLineageHost(context_ids={"unrelated-context"}))
    ids = {x.snapshot.snapshot_id for x in (a, c, d, e, f)}
    assert len(ids) == 5
    # An issued input is unchanged by later appends.
    round_input, _, store, host = _round6()
    before = (round_input.snapshot.snapshot_id, round_input.snapshot.records)
    store.append_sealed([fx.synthetic_record(6, 0)], host.exclusion_state(RUN).epoch)
    assert (round_input.snapshot.snapshot_id, round_input.snapshot.records) == before
    assert len(store) == 4


# =========================================================================== T1-4


def test_t1_4_golden_record_from_fixed_sources():
    summary = replace(fx.R5_SUMMARY, error="SENTINEL_SUMMARY_ERROR", tool_error_count=0)
    record = ic.build_record(
        root_run_id=RUN, round_index=5, entry_seq=0, attempt=1, task=fx.R5_PARAMS_LINEAGE,
        summary=summary, artifact=fx.artifact_for(summary, ("call_17", "call_18")),
        vulnerabilities=[fx.vulnerability("r5_params_notices", "w-9f0c", fx.R5_FINDING,
                                          fx.R5_ASSESSMENT)],
        assurance_policy_present=True,
    )
    assert record.visibility is Visibility.NOT_CLEAN   # summary.error fails the clean rule
    assert record.error_code == "error"
    assert record.profile_id == fx.R5_PARAMS_LINEAGE.profile_id
    assert record.edges == (ic.LineageEdge(EdgeKind.PRIOR_INTENT_REF, "r3_recon_notices"),)
    assert record.card.label == "param_discover on notices search"
    assert record.card.subject == "https://bank.example/api/notices/search"
    assert record.outcomes == (OutcomeFact(0, "sqli", "REVIEW", "UNVERIFIED_CANDIDATE",
                                           "specialist_verifier", "verifier"),)
    assert [p.reference_id for p in record.pointers] == ["call_17", "call_18", "call_21"]
    assert "SENTINEL_SUMMARY_ERROR" not in repr(record)
    assert "SENTINEL_SUMMARY_ERROR" not in ref.dumps(ref.card_json(record))


# =========================================================================== T1-4b


SENTINELS = ("S_INTENT", "S_TASK", "S_INSTR", "S_TARGET", "S_INPUT", "S_FINAL", "S_FIND",
             "S_DISC", "S_ERROR")


def _private_task(identifier):
    return IntentTask(
        id=identifier, intent="S_INTENT", task="S_TASK", instructions="S_INSTR", tools=(),
        max_steps=8, max_tool_calls=16, target="https://bank.example/S_TARGET",
        inputs=("S_INPUT",), depends_on=("r3_recon_notices",), discovery_ids=("S_DISC",),
    )


def test_t1_4b_private_tasks_are_decided_before_any_derivation():
    params = set(inspect.signature(build_private_record).parameters)
    assert params == {
        "root_run_id", "round_index", "entry_seq", "intent_id", "attempt", "profile_id",
        "depends_on", "worker_run_id", "skip_kind", "reason_code", "completed_ok",
    }
    failed_summary = IntentExecutionSummary(
        intent_id="pa", worker_run_id="w-pa", round_index=1, intent="S_INTENT",
        target="https://bank.example/S_TARGET", stop_reason=StopReason.MODEL_ERROR,
        final_text="S_FINAL", steps=1, tool_calls=1,
        findings=(Finding("sqli", Verdict.FAIL, "S_FIND", "t", "S_FIND"),),
        discoveries=(Discovery("disc_000000000001", "path", "S_DISC", "pa", "w-pa", "c"),),
        error="S_ERROR",
    )
    cases = {
        "pa": (SkipKind.NONE, failed_summary, "private_failed", "document_worker_failed"),
        "pb": (SkipKind.UNSTARTED, None, "skipped:budget", ""),
        "pc": (SkipKind.NO_ARTIFACT, None, "skipped:worker_error", ""),
    }
    records = []
    for seq, (identifier, (kind, summary, end, error_code)) in enumerate(cases.items()):
        record = build_entry_record(
            root_run_id=RUN, round_index=1, entry_seq=seq, attempt=1,
            task=_private_task(identifier), skip_kind=kind,
            reason_code="budget" if kind is SkipKind.UNSTARTED else "worker_error",
            summary=summary, artifact=fx.artifact_for(summary) if summary else None,
            vulnerabilities=(), assurance_policy_present=True,
        )
        assert record.visibility is Visibility.PRIVATE_DOCUMENT
        assert record.card.end == end and record.error_code == error_code
        assert record.card.skip_kind is kind and record.card.label == "private document work"
        assert record.edges == (ic.LineageEdge(EdgeKind.DEPENDS_ON, "r3_recon_notices"),)
        records.append(record)
    round_input, handoff, *_ = fx.issue(tuple(records), for_round=2)
    text = repr(records) + ref.dumps(ref.segment(round_input, decide=True))
    for sentinel in SENTINELS:
        assert sentinel not in text, sentinel
    # Control: a public unstarted task keeps its label and subject.
    public = build_entry_record(
        root_run_id=RUN, round_index=1, entry_seq=0, attempt=1, task=fx.R1_ADMIN,
        skip_kind=SkipKind.UNSTARTED, reason_code="budget", summary=None, artifact=None,
        vulnerabilities=(), assurance_policy_present=True,
    )
    assert public.visibility is Visibility.SKIPPED
    assert (public.card.label, public.card.subject) == (
        "admin export check", "https://bank.example/admin/export")


# =========================================================================== T1-4c


def test_t1_4c_errored_public_producer_is_shown_to_the_planner_and_never_to_a_worker():
    summary = replace(
        fx.R5_SUMMARY, final_text="S1_FINAL_TEXT", error="S2_SUMMARY_ERROR", tool_error_count=1,
        findings=(replace(fx.R5_FINDING, check="s3sentinel"),),
    )
    record = ic.build_record(
        root_run_id=RUN, round_index=5, entry_seq=0, attempt=1, task=fx.R5_PARAMS_LINEAGE,
        summary=summary, artifact=fx.artifact_for(summary, ("call_17",)),
        vulnerabilities=[fx.vulnerability("r5_params_notices", "w-9f0c", summary.findings[0],
                                          fx.R5_ASSESSMENT)],
        assurance_policy_present=True,
    )
    round_input, handoff, *_ = fx.issue((fx.round6_records()[0], record), for_round=6)
    overlay = ref.overlay(round_input.snapshot.records, 6, frozenset())[0]
    item = next(x for x in overlay if x["id"] == "r5_params_notices")
    assert "S1_FINAL_TEXT" in item["detail_text"] and item["error_code"] == "tool_errors"
    assert item["outcomes"][0][0] == "s3sentinel"
    assert "S2_SUMMARY_ERROR" not in _emitted(round_input) + repr(round_input)
    disclosure = _disclose(round_input, handoff, "r5_params_notices")
    assert disclosure.rejection is RejectionCode.PRODUCER_NOT_CLEAN and disclosure.view is None
    assert _disclose(round_input, handoff, "r3_recon_notices").view is not None   # control


# =========================================================================== T1-5


def test_t1_5_caps_and_exact_counts():
    worker = "w-caps"
    findings = tuple(Finding("sqli", Verdict.REVIEW, "t", "x", "r", reason_code="R")
                     for _ in range(30))
    keys = tuple(f"tx_{n:02d}" for n in range(40))
    summary = IntentExecutionSummary(
        intent_id="caps", worker_run_id=worker, round_index=1, intent="caps", target=fx.SEARCH,
        stop_reason=StopReason.COMPLETED, final_text="ok", steps=1, tool_calls=1,
        findings=findings, evidence_ids=("tx_00", "tx_39", "ev_extra"),
        tool_activities=tuple(
            ToolActivitySummary(f"b{n}", f"tool{n}", ToolStatus.BLOCKED) for n in range(5)),
        discoveries=tuple(
            Discovery(f"disc_{n:012d}", "path", "/p", "caps", worker, "c") for n in range(20)),
    )
    record = ic.build_record(
        root_run_id=RUN, round_index=1, entry_seq=0, attempt=1,
        task=fx._task("caps", "caps", fx.SEARCH), summary=summary,
        artifact=fx.artifact_for(summary, keys),
        vulnerabilities=[fx.vulnerability("caps", worker, f, fx.assessed(worker, n), number=n)
                         for n, f in enumerate(findings)],
        assurance_policy_present=True,
    )
    counts = {p.reference_kind: p.count for p in record.pointers_omitted}
    kinds = [p.reference_kind for p in record.pointers]
    assert (len(record.outcomes), record.outcomes_omitted) == (16, 14)
    assert (len(record.card.outcomes), record.card.outcomes_omitted) == (8, 22)
    assert kinds.count(ReferenceKind.TRANSACTION) == 16 and counts[ReferenceKind.TRANSACTION] == 24
    txn = [p.reference_id for p in record.pointers if p.reference_kind is ReferenceKind.TRANSACTION]
    assert txn[:2] == ["tx_00", "tx_39"]                       # evidence-cited first
    assert txn[2:6] == ["tx_01", "tx_02", "tx_03", "tx_04"]     # then first 4 of the rest
    assert txn[6:] == [f"tx_{n:02d}" for n in range(29, 39)]    # and the last of the rest
    evidence = [p.reference_id for p in record.pointers
                if p.reference_kind is ReferenceKind.EVIDENCE]
    assert evidence == ["ev_extra"] and record.card.evidence_count == 1   # emitted once
    assert kinds.count(ReferenceKind.DISCOVERY) == 10 and counts[ReferenceKind.DISCOVERY] == 10
    assert len(record.card.discovery_ids) == 6 and record.card.discovery_count == 20
    assert (len(record.card.blockers), record.card.blockers_omitted) == (3, 2)
    assert record.card.txn_count == 40


# =========================================================================== T1-6


EXCLUDED_VALUES = {
    "worker_label": f"{RUN}-alice",
    "experiment": "experiment_auth",
    "ui": "ui-phpsessid",
    "handle": "ctx-7",
    "secret": "s3cr3tvalue",
}


def _seeded(slot: str, value: str):
    """Round-6 inputs with `value` placed in one data slot."""
    r3, r5, r5x = fx.round6_records()
    host_accounts = [(fx.ORIGIN, "alice", "lease_fresh")]
    work = dict(fx.SPEC.required_work)
    summary, task = fx.R5_SUMMARY, fx.R5_PARAMS_LINEAGE
    masked = ("call_17", "call_18")
    finding = fx.R5_FINDING
    if slot == "final_text":
        summary = replace(summary, final_text=f"detail {value} here")
    elif slot == "label":
        task = replace(task, intent=f"probe {value} here")
    elif slot == "target_path":
        task = replace(task, target=f"https://bank.example/api/{value}/x")
    elif slot == "check":
        finding = replace(finding, check=value.lower())
    elif slot == "reason_code":
        finding = replace(finding, reason_code=value)
    elif slot == "pointer_id":
        masked = ("call_17", value)
    elif slot == "discovery_id":
        summary = replace(summary, discoveries=(
            Discovery(value, "path", "/p", task.id, "w-9f0c", "c"),))
    elif slot == "parent_id":
        task = replace(task, prior_intent_refs=(value,))
    elif slot == "account_alias":
        host_accounts = [(fx.ORIGIN, value, "lease_fresh"), (fx.ORIGIN, "bob", "lease_fresh")]
    elif slot == "account_origin":
        host_accounts = [(f"https://{value}.example", "carol", "lease_fresh"),
                         (fx.ORIGIN, "bob", "lease_fresh")]
    elif slot == "required_work":
        work = {value: ("a1", "a2"), "login_and_list": ("r6_login", "r6_list")}
    summary = replace(summary, findings=(finding,))
    r5 = ic.build_record(
        root_run_id=RUN, round_index=5, entry_seq=0, attempt=1, task=task, summary=summary,
        artifact=fx.artifact_for(summary, masked),
        vulnerabilities=[fx.vulnerability(task.id, "w-9f0c", finding, fx.R5_ASSESSMENT)],
        assurance_policy_present=True,
    )
    return (r3, r5, r5x), host_accounts, work


SLOTS = ("final_text", "label", "target_path", "check", "reason_code", "pointer_id",
         "discovery_id", "parent_id", "account_alias", "account_origin", "required_work")


@pytest.mark.parametrize("source", sorted(EXCLUDED_VALUES))
@pytest.mark.parametrize("slot", SLOTS)
def test_t1_6a_excluded_data_values_never_reach_an_emitted_key(slot, source):
    value = EXCLUDED_VALUES[source]
    records, accounts, work = _seeded(slot, value)

    def emitted(exclude: bool):
        host = fx.FakeLineageHost(accounts=accounts)
        if exclude and source == "secret":
            host.add_secret(value)
        elif exclude and source != "handle":
            host.register(value)
        round_input, handoff, *_ = fx.issue(records, for_round=6, host=host, read_accounts=True)
        if not exclude and source == "handle":
            return None, round_input
        seg = ref.segment(round_input, decide=True, required_work=work,
                          open_work=frozenset(work))
        views = [render_worker_view(_disclose(round_input, handoff, p).view)[1]
                 for p in ("r5_params_notices", "r3_recon_notices")
                 if _disclose(round_input, handoff, p).view is not None]
        return ref.dumps(seg) + "\n".join(views), round_input

    text, round_input = emitted(True)
    assert value not in text and value.lower() not in text
    seg = ref.segment(round_input, decide=True, required_work=work, open_work=frozenset(work))
    moved = (
        sum(c["suppressed"] for c in seg["intent_ledger"])
        + sum(sum(o["pointers_omitted"].values()) + o["detail_omitted_bytes"]
              for o in seg["active_intent_contexts"])
        + seg["pinned_facts"]["accounts_omitted_count"]
        + seg["lineage_unresolved"]["open_required_work_omitted"]
        + sum(c["parents_omitted"] for c in seg["intent_ledger"])
        + sum(c["discovery_count"] - len(c["discoveries"]) for c in seg["intent_ledger"])
        + sum(1 for c in seg["intent_ledger"] if c["end"] == "redacted")
    )
    assert moved > 0, "the documented count did not move"
    if source != "handle":
        control, _ = emitted(False)
        assert value in control or value.lower() in control   # the value is emitted otherwise


def test_t1_6a_capture_keys_mask_detail_before_the_exclusion_check():
    summary = replace(fx.R5_SUMMARY, final_text="token=abcd1234 Bearer zzzzzzzz and KEYVAL")
    for keys in ((), ("KEYVAL",)):
        record = ic.build_record(
            root_run_id=RUN, round_index=5, entry_seq=0, attempt=1, task=fx.R5_PARAMS_LINEAGE,
            summary=summary, artifact=fx.artifact_for(summary), vulnerabilities=(),
            assurance_policy_present=True, known_secrets=keys,
        )
        assert "zzzzzzzz" not in record.detail_text
        assert ("KEYVAL" in record.detail_text) == (not keys)


def test_t1_6b_required_values_tombstone_and_privacy_survives_suppression():
    host = fx.FakeLineageHost(context_ids={"w-9f0c"})
    round_input, handoff, *_ = _round6(host=host)
    tomb = round_input.snapshot.records[1]
    assert tomb.redacted and tomb.visibility is Visibility.SHAREABLE
    assert ref.card_json(tomb)["id"] == "" and ref.card_json(tomb)["end"] == "redacted"
    assert _disclose(round_input, handoff, "r5_params_notices").rejection is (
        RejectionCode.PRODUCER_REDACTED)
    assert round_input.membership.executed[1] == ("r5_params_notices", "w-9f0c", 1)
    private = fx.private_record(intent_id="p1", worker_run_id="w-doc")
    p_input, p_handoff, *_ = fx.issue((private,), for_round=2,
                                      host=fx.FakeLineageHost(context_ids={"w-doc"}))
    assert p_input.snapshot.records[0].redacted
    assert p_input.snapshot.records[0].visibility is Visibility.PRIVATE_DOCUMENT
    assert _disclose(p_input, p_handoff, "p1").rejection is RejectionCode.PRODUCER_PRIVATE
    state = host.exclusion_state(RUN)
    assert classify_own_id("w-9f0c", exclusion=state, final_ids=frozenset()) is (
        RejectionCode.ID_EXCLUDED)
    assert classify_own_id("fresh_id", exclusion=state, final_ids=frozenset()) is None
    assert classify_own_id("x\n", exclusion=state, final_ids=frozenset()) is (
        RejectionCode.ID_MALFORMED)
    assert classify_own_id("used", exclusion=state, final_ids=frozenset({"used"})) is (
        RejectionCode.ID_FINAL)


def test_t1_6c_composed_label_is_checked_as_one_string():
    round_input, handoff, *_ = _round6(host=fx.FakeLineageHost(context_ids={"prior_intent"}))
    for producer in ("r3_recon_notices", "r5_params_notices"):
        assert _disclose(round_input, handoff, producer).rejection is (
            RejectionCode.PRODUCER_REDACTED)
    round_input, handoff, *_ = _round6(host=fx.FakeLineageHost(context_ids={"intent:r3"}))
    assert _disclose(round_input, handoff, "r3_recon_notices").rejection is (
        RejectionCode.PRODUCER_REDACTED)
    assert _disclose(round_input, handoff, "r5_params_notices").view is not None


def test_t1_6d_constants_are_exempt():
    base, *_ = _round6()
    registered, *_ = _round6(
        host=fx.FakeLineageHost(context_ids={"other", "skipped", "shareable", "redacted"}))
    assert _emitted(base) == _emitted(registered)
    assert base.exclusion.epoch != registered.exclusion.epoch


def test_t1_6e_late_registration_reprojects_without_touching_sealed_identity():
    host = fx.FakeLineageHost()
    first, _, store, _ = _round6(host=host)
    host.register("notices search")
    second = store.issue_round_input(for_round=6, exclusion=host.exclusion_state(RUN),
                                     accounts=None)
    assert second.snapshot.records[1].card.label == ""
    assert second.snapshot.records[1].card.suppressed == 1
    assert first.snapshot.records[1].card.label == "param_discover on notices search"
    assert second.exclusion.epoch != first.exclusion.epoch
    assert second.snapshot.snapshot_id != first.snapshot.snapshot_id
    assert store.check_identity(5, 0, intent_id="r5_params_notices", attempt=1,
                                worker_run_id="w-9f0c", skip_kind=SkipKind.NONE)
    assert store.append_sealed(fx.round6_records(), host.exclusion_state(RUN).epoch) == 0


def test_t1_6f_incomplete_index_suppresses_values_and_tombstones_records():
    round_input, handoff, *_ = _round6(host=fx.FakeLineageHost(complete=False))
    assert all(record.redacted for record in round_input.snapshot.records)
    assert round_input.exclusion.epoch.complete is False
    assert _disclose(round_input, handoff, "r5_params_notices").rejection is (
        RejectionCode.PRODUCER_REDACTED)


def _xss_store(store: AuthContextStore, context_id: str, run_id: str = RUN) -> None:
    origin = "https://bank.example"
    store.begin_xss_cookie_login(run_id, origin, "cred-1")
    cookies = httpx.Cookies()
    cookies.set("SESSIONID", "opaque-cookie-value", domain="bank.example")
    store.register_xss_cookie_session(
        context_id, run_id=run_id, origin=origin, credential_id="cred-1",
        verification_url=origin + "/me", cookies=cookies,
    )


def test_t1_6gh_both_insertion_apis_record_the_context_id_append_only(monkeypatch):
    store = AuthContextStore()
    calls = []
    original = store.register
    monkeypatch.setattr(store, "register", lambda *a, **k: (calls.append(1), original(*a, **k)))
    _xss_store(store, "xss-ctx-q9")
    assert calls == []
    assert store.ever_registered_context_ids() == frozenset({"xss-ctx-q9"})
    store.register("plain-ctx-7z", origin="https://bank.example", headers={"X-Api-Key": "k"})
    assert store.ever_registered_context_ids() == frozenset({"xss-ctx-q9", "plain-ctx-7z"})
    # Failed insertions record nothing.
    with pytest.raises(AuthContextError):
        store.register("plain-ctx-7z", origin="https://bank.example")
    cookies = httpx.Cookies()
    cookies.set("A", "b", domain="bank.example")
    with pytest.raises(AuthContextError):
        store.register_xss_cookie_session(
            "never-reserved", run_id=RUN, origin="https://bank.example", credential_id="c9",
            verification_url="https://bank.example/me", cookies=cookies)
    assert "never-reserved" not in store.ever_registered_context_ids()
    # A host reading this store moves the epoch by one per insertion and excludes the ID.
    epochs = []
    for _ in range(2):
        ids = store.ever_registered_context_ids()
        epochs.append(len(ids))
    state = ExclusionState(RUN, ExclusionEpoch(len(ids), 0, True), ids, lambda text: False)
    assert state.excluded("label with xss-ctx-q9 inside") and not state.excluded("ordinary")
    # Released context IDs stay excluded.
    store.begin_account_login(RUN, "https://bank.example", "alice")
    store.register("login-ctx-1", origin="https://bank.example")
    store.finish_account_login(RUN, "https://bank.example", "alice", "login-ctx-1",
                               worker_run_id="w-login")
    assert store.release_unpublished_worker_logins("w-login") == 1
    assert "login-ctx-1" in store.ever_registered_context_ids()


def test_t1_6h_only_insert_context_assigns_into_contexts():
    tree = ast.parse((SRC / "tools" / "auth.py").read_text())
    sites = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            for inner in ast.walk(node):
                targets = inner.targets if isinstance(inner, ast.Assign) else (
                    [inner.target] if isinstance(inner, (ast.AugAssign, ast.AnnAssign)) else [])
                for target in targets:
                    if (
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Attribute)
                        and target.value.attr == "_contexts"
                    ):
                        sites.append(node.name)
    assert sites == ["_insert_context"]


def test_t1_6_controls_and_absent_host():
    round_input, handoff, *_ = _round6(
        host=fx.FakeLineageHost(accounts=[(fx.ORIGIN, "alice", "lease_fresh")]),
        read_accounts=True,
    )
    text = _emitted(round_input, handoff, ("r5_params_notices",))
    assert "r5_params_notices" in text and '"account": "alice"' in text
    with pytest.raises(LineageFault) as caught:
        collect_account_states(fx.FakeLineageHost(), RUN, 1, (fx.ORIGIN,), None)
    assert caught.value.fault is SnapshotFault.EXCLUSION
    with pytest.raises(LineageFault):
        IntentContextStore(RUN, POLICY_1, True).issue_round_input(
            for_round=1, exclusion=None, accounts=None)


def test_t1_6_transaction_store_probe_is_keyed_by_run_and_bounded():
    store = TransactionStore()
    assert store.run_secret_epoch(RUN) == (0, True)
    assert store.run_text_contains_secret(RUN, "anything") is False
    store.register_run_secrets(RUN, "s3cr3tvalue")
    assert store.run_secret_epoch(RUN) == (1, True)
    assert store.run_text_contains_secret(RUN, "x s3cr3tvalue y") is True
    assert store.run_text_contains_secret(RUN, "ordinary") is False
    assert store.run_text_contains_secret("other-run", "x s3cr3tvalue y") is False
    assert store.run_text_contains_secret(RUN, "a" * 8193) is None
    store.mark_run_secret_coverage_incomplete(RUN)
    assert store.run_secret_epoch(RUN) == (1, False)
    assert store.run_text_contains_secret(RUN, "ordinary") is None


# =========================================================================== T1-7


def _variant_records(kind: str):
    r3, r5, r5x = fx.round6_records()
    if kind == "worker":
        r5 = replace(r5, worker_run_id="w-other", card=replace(r5.card, worker_run_id="w-other"),
                     pointers=tuple(replace(p, owner_worker_run_id="w-other")
                                    for p in r5.pointers))
        return (r3, r5, r5x)
    if kind == "attempt":
        early = replace(r5x, entry_seq=0, round_index=4, intent_id="r5_params_notices",
                        card=replace(r5x.card, round_index=4, intent_id="r5_params_notices"))
        r5 = replace(r5, attempt=2, card=replace(r5.card, attempt=2))
        return (r3, early, r5, r5x)
    if kind == "extra_skip":
        extra = replace(r5x, entry_seq=2, intent_id="r5_extra", card=replace(
            r5x.card, intent_id="r5_extra"))
        return (r3, r5, r5x, extra)
    if kind == "skip_kind":
        return (r3, r5, replace(r5x, card=replace(r5x.card, skip_kind=SkipKind.UNSTARTED)))
    raise AssertionError(kind)


def test_t1_7_verify_round_input_faults_in_order():
    x, h, store, host = _round6()
    kw = {"expected_run_id": RUN, "round_index": 6, "expected_policy_id": POLICY_1_ID}
    assert verify_round_input(x, h, **kw) is None
    assert verify_round_input(None, h, **kw) is SnapshotFault.MISSING
    assert verify_round_input(x, None, **kw) is SnapshotFault.MISSING
    assert verify_round_input(x, h, **{**kw, "expected_run_id": "run-a"}) is (
        SnapshotFault.FOREIGN_RUN)
    y, yh, *_ = fx.issue(fx.round6_records(), for_round=7)
    assert verify_round_input(y, yh, **kw) is SnapshotFault.WRONG_ROUND
    z, zh, *_ = _round6(policy=fx.identity_only_policy())
    assert verify_round_input(z, zh, **kw) is SnapshotFault.POLICY
    flipped, *_ = fx.issue(fx.round6_records(assurance=False), for_round=6, assurance=False)
    assert verify_round_input(flipped, h, **kw) is SnapshotFault.ASSURANCE
    for kind in ("worker", "attempt", "extra_skip", "skip_kind"):
        variant, *_ = fx.issue(_variant_records(kind), for_round=6)
        assert verify_round_input(variant, h, **kw) is SnapshotFault.MEMBERSHIP, kind
        with pytest.raises(LineageFault) as caught:
            _disclose(variant, h, "r3_recon_notices")
        assert caught.value.fault is SnapshotFault.MEMBERSHIP
        with pytest.raises(LineageFault):
            _refs(variant, h, ["r3_recon_notices"])
    other_accounts = store.issue_round_input(
        for_round=6, exclusion=h.exclusion, accounts=AccountStates(
            RUN, 6, (ic.AccountStateRow(fx.ORIGIN, "mallory", "lease_fresh"),), 1, 0))
    assert verify_round_input(other_accounts, h, **kw) is SnapshotFault.BINDING
    # Empty first rounds that differ only in the assurance bit.
    e1, eh1, *_ = fx.issue((), for_round=1, accounts=fx.empty_accounts(1))
    e2, *_ = fx.issue((), for_round=1, assurance=False, accounts=fx.empty_accounts(1))
    assert verify_round_input(e2, eh1, **{**kw, "round_index": 1}) is SnapshotFault.ASSURANCE
    assert verify_round_input(e1, eh1, **{**kw, "round_index": 1}) is None


def test_t1_7_equal_epoch_state_substitution_is_caught_by_identity():
    host = fx.FakeLineageHost()
    store = IntentContextStore(RUN, POLICY_1, True)
    store.append_sealed(fx.round6_records(), ExclusionEpoch(0, 0, True))
    s = ExclusionState(RUN, ExclusionEpoch(1, 0, True), frozenset({"zz-unrelated"}),
                       lambda text: False)
    s_prime = ExclusionState(RUN, ExclusionEpoch(1, 0, True), frozenset({"r5_params"}),
                             lambda text: False)
    x = store.issue_round_input(for_round=6, exclusion=s, accounts=None)
    h = freeze_handoff(x, run_id=RUN, round_index=6, policy_id=POLICY_1_ID,
                       assurance_policy_present=True, journal_membership=x.membership,
                       exclusion=s)
    fields = {f.name: getattr(x, f.name) for f in dataclasses.fields(x)}
    x2 = LineageRoundInput(**{**fields, "exclusion": s_prime})
    assert x2.binding == h.input_binding
    kw = {"expected_run_id": RUN, "round_index": 6, "expected_policy_id": POLICY_1_ID}
    assert verify_round_input(x2, h, **kw) is SnapshotFault.EXCLUSION
    with pytest.raises(LineageFault) as caught:
        _disclose(x2, h, "r5_params_notices")
    assert caught.value.fault is SnapshotFault.EXCLUSION
    with pytest.raises(LineageFault):
        _refs(x2, h, ["r5_params_notices"])
    with pytest.raises(LineageFault) as caught:
        freeze_handoff(x2, run_id=RUN, round_index=6, policy_id=POLICY_1_ID,
                       assurance_policy_present=True, journal_membership=x.membership,
                       exclusion=s)
    assert caught.value.fault is SnapshotFault.EXCLUSION
    with pytest.raises(LineageFault):
        rebind_handoff(h, x2, exclusion=s)
    x3 = store.issue_round_input(for_round=6, exclusion=s_prime, accounts=None)
    with pytest.raises(LineageFault) as caught:
        rebind_handoff(h, x3, exclusion=s_prime)     # equal epoch: not an advance
    assert caught.value.fault is SnapshotFault.EXCLUSION
    # Controls: the admitted pair discloses; a genuine advance rebinds.
    assert _disclose(x, h, "r5_params_notices").view is not None
    s1 = ExclusionState(RUN, ExclusionEpoch(2, 0, True), frozenset({"zz-unrelated", "zz2"}),
                        lambda text: False)
    x1 = store.issue_round_input(for_round=6, exclusion=s1, accounts=None)
    h1 = rebind_handoff(h, x1, exclusion=s1)
    assert h1.exclusion is s1 and verify_round_input(x1, h1, **kw) is None
    assert verify_round_input(x, h1, **kw) is SnapshotFault.BINDING
    # Negative control: without comparison 8 the substituted state would answer differently.
    h2 = freeze_handoff(x2, run_id=RUN, round_index=6, policy_id=POLICY_1_ID,
                        assurance_policy_present=True, journal_membership=x.membership,
                        exclusion=s_prime)
    assert _disclose(x2, h2, "r5_params_notices").rejection is RejectionCode.PRODUCER_REDACTED
    del host


def test_t1_7_frozen_membership_and_executed_projection():
    x, h, *_ = _round6()
    kw = {"expected_run_id": RUN, "round_index": 6, "expected_policy_id": POLICY_1_ID}
    prior = [("r3_recon_notices", "w-77aa"), ("r5_params_notices", "w-9f0c")]
    assert verify_round_input(x, h, **kw, executed=prior) is None
    with_current = prior + [("r6_a", "w-6a"), ("r6_b", "w-6b")]   # current-round summaries
    assert verify_round_input(x, h, **kw, executed=with_current) is SnapshotFault.MEMBERSHIP
    assert verify_round_input(x, h, **kw) is None     # the engine gates pass executed=None


def test_t1_7_construction_binding_refuses_foreign_account_rows():
    x, *_ = _round6()
    fields = {f.name: getattr(x, f.name) for f in dataclasses.fields(x)}
    for accounts in (AccountStates("run-b", 6, (), 0, 0), AccountStates(RUN, 5, (), 0, 0)):
        binding = ic.compute_binding(
            run_id=RUN, round_index=6, policy_id=POLICY_1_ID, assurance_policy_present=True,
            epoch=x.exclusion.epoch, snapshot_id=x.snapshot.snapshot_id,
            membership=x.membership, accounts=accounts)
        with pytest.raises(LineageContractError):
            LineageRoundInput(**{**fields, "accounts": accounts, "binding": binding})


def test_t1_7_trust_root_handoff_built_only_by_freeze_and_rebind():
    owners = {}
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for func in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            for call in [n for n in ast.walk(func) if isinstance(n, ast.Call)]:
                name = getattr(call.func, "id", getattr(call.func, "attr", ""))
                if name in ("LineageHandoff", "freeze_handoff", "rebind_handoff"):
                    owners.setdefault(name, set()).add(
                        (path.relative_to(SRC).as_posix(), func.name))
    assert owners["LineageHandoff"] == {
        ("intent_context.py", "freeze_handoff"), ("intent_context.py", "rebind_handoff")}
    for name in ("freeze_handoff", "rebind_handoff"):
        assert {p for p, _ in owners.get(name, set())} <= {"engine/lineage.py"}


def test_t1_7_rejection_table_and_allow_control():
    producers = (
        *fx.round6_records(),
        fx.private_record(round_index=5, entry_seq=2, intent_id="r5_private",
                          worker_run_id="w-doc"),
    )
    not_clean_summary = replace(fx.R3_SUMMARY, intent_id="r5_failed", tool_error_count=1)
    failed = ic.build_record(
        root_run_id=RUN, round_index=5, entry_seq=3, attempt=1,
        task=fx._task("r5_failed", "f", fx.SEARCH), summary=not_clean_summary,
        artifact=fx.artifact_for(not_clean_summary), vulnerabilities=(),
        assurance_policy_present=True)
    x, h, *_ = fx.issue((*producers, failed), for_round=6,
                        host=fx.FakeLineageHost(context_ids={"w-77aa"}))
    expect = {
        "bad id!": RejectionCode.MALFORMED,
        "nobody": RejectionCode.UNKNOWN,
        "r5_export": RejectionCode.NOT_EXECUTED,
        "r5_private": RejectionCode.PRODUCER_PRIVATE,
        "r5_failed": RejectionCode.PRODUCER_NOT_CLEAN,
        "r3_recon_notices": RejectionCode.PRODUCER_REDACTED,
    }
    for producer, code in expect.items():
        assert _disclose(x, h, producer).rejection is code, producer
    assert _disclose(x, h, "r5_params_notices", "document_reader").rejection is (
        RejectionCode.CONSUMER_PRIVATE)
    assert _disclose(x, h, "r5_params_notices", private=True).rejection is (
        RejectionCode.CONSUMER_PRIVATE)
    narrow = fx.build_policy([("general", "general")])
    y, yh, *_ = _round6(policy=narrow)
    assert _disclose(y, yh, "r5_params_notices", "pentest_oracle",
                     policy_id=narrow.policy_id).rejection is RejectionCode.PROFILE_DENIED
    full = _disclose(x, h, "r5_params_notices", "pentest_oracle")
    assert full.rejection is None and full.view.granted == ic.GRANT_ORDER


# =========================================================================== T1-8


def test_t1_8_private_producers_and_consumers():
    reporter = fx.private_record(round_index=5, entry_seq=2, intent_id="p_audit",
                                 profile_id="reporting_audit", worker_run_id="w-aud")
    with_inputs = build_entry_record(
        root_run_id=RUN, round_index=5, entry_seq=3, attempt=1,
        task=replace(fx._task("p_inputs", "x", fx.SEARCH), inputs=("doc1",)),
        skip_kind=SkipKind.NONE, reason_code="", summary=replace(
            fx.R3_SUMMARY, intent_id="p_inputs", worker_run_id="w-in"),
        artifact=fx.artifact_for(fx.R3_SUMMARY), vulnerabilities=(),
        assurance_policy_present=True)
    x, h, *_ = fx.issue((*fx.round6_records(), reporter, with_inputs), for_round=6)
    assert _disclose(x, h, "p_audit").rejection is RejectionCode.PRODUCER_PRIVATE
    assert _disclose(x, h, "p_inputs").rejection is RejectionCode.PRODUCER_PRIVATE
    for profile in ("reporting_audit", "document_reader"):
        assert profile not in SHARING_PROFILES
        assert _disclose(x, h, "r3_recon_notices", profile).rejection is (
            RejectionCode.CONSUMER_PRIVATE)
    assert _disclose(x, h, "r3_recon_notices", private=True).rejection is (
        RejectionCode.CONSUMER_PRIVATE)
    assert _disclose(x, h, "r3_recon_notices").view is not None


# =========================================================================== T1-8b


def test_t1_8b_partial_grants_fix_the_key_set_in_every_form():
    identity = fx.identity_only_policy()
    x, h, *_ = _round6(policy=identity)
    line = render_worker_view(_disclose(x, h, "r5_params_notices",
                                        policy_id=identity.policy_id).view)[1]
    w6 = json.loads(fx.load_wire_lines()["W-6"]["line"])
    assert set(json.loads(line)) == set(w6)
    txn_only = fx.build_policy([("general", "general")], outcome=False,
                               pointer_kinds=(ReferenceKind.TRANSACTION,))
    x, h, *_ = _round6(policy=txn_only)
    rich = json.loads(render_worker_view(_disclose(
        x, h, "r5_params_notices", policy_id=txn_only.policy_id).view)[1])
    assert {p[1] for p in rich["pointers"]} == {"transaction"}
    assert list(rich["pointers_omitted"]) == ["transaction"] and "outcomes" not in rich
    empty = json.loads(render_worker_view(_disclose(
        x, h, "r3_recon_notices", policy_id=txn_only.policy_id).view)[1])
    assert set(empty) == set(rich)
    wide = fx.wide_scan_policy()
    x, h, *_ = fx.issue((fx.wide_scan_record(),), for_round=8, policy=wide)
    view = _disclose(x, h, "r7_wide_scan", policy_id=wide.policy_id).view
    minimal = json.loads(render_worker_view(view, max_bytes=290)[1])
    full = json.loads(render_worker_view(view)[1])
    assert set(minimal) == set(full) and list(minimal["pointers_omitted"]) == ["transaction"]


# =========================================================================== T1-9


def test_t1_9_legacy_bytes_unchanged():
    literals = fx.load_legacy("legacy_to_jsonable")
    assert literals["base_commit"] == fx.BASE_COMMIT
    assert json.dumps(to_jsonable(fx.R5_PARAMS), ensure_ascii=False) == literals["intent_task"]
    assert json.dumps(to_jsonable(RunConstraints()), ensure_ascii=False) == literals[
        "run_constraints"]
    for name in fx.LEGACY_CASES:
        recorded = fx.load_legacy(name)
        assert recorded["base_commit"] == fx.BASE_COMMIT
        current = fx.build_legacy(name)
        assert current["system"] == recorded["system"], name
        assert current["user"] == recorded["user"], name
    assert "prior_intent_refs" not in json.dumps(to_jsonable(fx.R5_PARAMS))
    assert "context_mode" not in json.dumps(to_jsonable(RunConstraints()))


# =========================================================================== T1-10


def test_t1_10_no_policy_means_no_outcome_and_no_blocker_anywhere():
    summary = replace(
        fx.R3_SUMMARY, findings=(fx.R1_SCAN_FINDING,), tool_activities=(
            ToolActivitySummary("c1", "http_request", ToolStatus.BLOCKED),
            ToolActivitySummary("c2", "ghost_tool", ToolStatus.UNKNOWN_TOOL)))
    vulns = [fx.vulnerability("r3_recon_notices", "w-77aa", fx.R1_SCAN_FINDING,
                              fx.assessed("w-77aa", 0))]
    for assurance in (False, True):
        record = ic.build_record(
            root_run_id=RUN, round_index=3, entry_seq=0, attempt=1, task=fx.R3_RECON,
            summary=summary, artifact=fx.artifact_for(summary, ("call_4",)),
            vulnerabilities=vulns, assurance_policy_present=assurance)
        x, h, *_ = fx.issue((record,), for_round=4, assurance=assurance)
        view = json.loads(render_worker_view(_disclose(x, h, "r3_recon_notices").view)[1])
        if not assurance:
            assert record.outcomes == () and record.card.blockers == ()
            assert record.outcomes_available is False and view["outcomes"] == []
            assert view["outcomes_available"] is False
        else:
            assert len(record.outcomes) == 1 and len(record.card.blockers) == 2
    two = (Finding("sqli", Verdict.FAIL, "a", "t", "r", reason_code="A"),
           Finding("sqli", Verdict.REVIEW, "b", "t", "r", reason_code="B"))
    rows = [fx.vulnerability("r3_recon_notices", "w-77aa", f, fx.assessed("w-77aa", n), number=n)
            for n, f in enumerate(two)]
    record = ic.build_record(
        root_run_id=RUN, round_index=3, entry_seq=0, attempt=1, task=fx.R3_RECON,
        summary=fx.R3_SUMMARY, artifact=fx.artifact_for(fx.R3_SUMMARY), vulnerabilities=rows,
        assurance_policy_present=True)
    assert [f.finding_index for f in record.outcomes] == [0, 1]
    misaligned = [rows[0], replace(rows[1], assessment=fx.assessed("w-77aa", 5))]
    record = ic.build_record(
        root_run_id=RUN, round_index=3, entry_seq=0, attempt=1, task=fx.R3_RECON,
        summary=fx.R3_SUMMARY, artifact=fx.artifact_for(fx.R3_SUMMARY),
        vulnerabilities=misaligned, assurance_policy_present=True)
    assert len(record.outcomes) == 1 and record.outcomes_omitted == 1


# =========================================================================== T1-11


def _max_view(**changes):
    row = OutcomeFact(0, "c" * 48, "REVIEW", "r" * 64, "specialist_verifier",
                      "model_directed_rule")
    base = dict(
        snapshot_id="0" * 64, intent_id="a" * 64, attempt=9_999_999, round_index=9_999_999,
        profile_id="p" * 64, end="e" * 48, clean=False, granted=ic.GRANT_ORDER,
        outcomes=tuple(replace(row, finding_index=n) for n in range(16)),
        outcomes_omitted=9_999_999 - 16, outcomes_available=True, pointers=(),
        pointers_omitted=tuple(PointerOmission(k, 9_999_999) for k in ReferenceKind),
    )
    base.update(changes)
    return WorkerPriorIntentView(**base)


def test_t1_11_byte_bounds_recomputed_from_constants():
    longest = max(ic.ASSURANCE_TIERS, key=len), max(ic.PRODUCER_KINDS, key=len)
    row = json.dumps(["c" * 48, max(("FAIL", "REVIEW", "PASS"), key=len), "r" * 64, *longest],
                     separators=(",", ":"))
    pointer = json.dumps(["o" * 128, max((k.value for k in ReferenceKind), key=len), "i" * 128],
                         separators=(",", ":"))
    minimal = _max_view(outcomes=(), outcomes_omitted=9_999_999, outcomes_available=False)
    assert (len(row), len(pointer)) == (172, 277)
    assert len(render_worker_view(minimal)[1]) == MIN_VIEW_MAX_BYTES == 535
    assert ic.MAX_WORKER_VIEW_BUNDLE_BYTES == 5 * (MAX_WORKER_VIEW_BYTES + 194) + 37


def test_t1_11_production_limit_keeps_eight_rows_and_forced_reduction_reaches_minimal():
    view = _max_view()   # 7-digit counts, 16 rows of 172 bytes, no pointers
    label, text = render_worker_view(view)
    data = json.loads(text)
    assert label == "prior_intent:" + "a" * 64
    assert len(text.encode()) <= MAX_WORKER_VIEW_BYTES and len(text.encode()) == 1917
    assert len(data["outcomes"]) == 8 and data["outcomes_omitted"] == 9_999_983 + 8
    assert [row[0] for row in data["outcomes"]] == ["c" * 48] * 8
    forced = render_worker_view(view, max_bytes=600)[1]
    assert json.loads(forced)["outcomes"] == []
    assert json.loads(forced)["outcomes_omitted"] == 9_999_999
    assert render_worker_view(view, max_bytes=706)[1].count("c" * 48) == 1   # one row needs 706
    assert render_worker_view(view, max_bytes=705)[1] == forced
    assert len(forced.encode()) == 534
    wide = fx.wide_scan_policy()
    x, h, *_ = fx.issue((fx.wide_scan_record(),), for_round=8, policy=wide)
    w7 = _disclose(x, h, "r7_wide_scan", policy_id=wide.policy_id).view
    assert render_worker_view(w7, max_bytes=290)[1] == fx.load_wire_lines()["W-7"]["line"]
    assert render_worker_view(w7, max_bytes=289) is RejectionCode.VIEW_TOO_LARGE
    assert len(json.loads(render_worker_view(w7)[1])["outcomes"]) >= 1
    for bad in (0, 2049, True):
        with pytest.raises(LineageContractError):
            render_worker_view(w7, max_bytes=bad)


def test_t1_11_reduction_walks_steps_in_order():
    x, h, *_ = fx.issue((fx.wide_scan_record(),), for_round=8)
    view = _disclose(x, h, "r7_wide_scan").view
    full = json.loads(render_worker_view(view)[1])
    seen = []
    for budget in range(len(ref.dumps(full)), 200, -7):
        result = render_worker_view(view, max_bytes=min(budget, 2048))
        if result is RejectionCode.VIEW_TOO_LARGE:
            break
        data = json.loads(result[1])
        state = (data["pointers_omitted"]["transaction"], data["pointers_omitted"]["evidence"],
                 data["pointers_omitted"]["discovery"], data["outcomes_omitted"])
        seen.append(state)
    for before, after in zip(seen, seen[1:], strict=False):
        assert all(a >= b for a, b in zip(after, before, strict=True))
        if after[1] > before[1]:
            assert after[0] == 9
        if after[2] > before[2]:
            assert after[1] == 4
        if after[3] > before[3]:
            assert after[2] == 2
    assert seen[-1] == (9, 4, 2, 16)


def test_t1_11_no_src_call_passes_max_bytes():
    for path in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call) and getattr(
                node.func, "id", getattr(node.func, "attr", "")
            ) == "render_worker_view":
                assert all(k.arg != "max_bytes" for k in node.keywords), path


# =========================================================================== T1-12


def test_t1_12_check_prior_intent_refs():
    x, h, *_ = _round6()
    assert _refs(None, None, [], mode=LINEAGE) == ()
    for refs in (["r1"], ["r1"] * 1000):
        for round_input in (None, x):
            assert _refs(round_input, None, refs, mode=CONTEXT_MODE_LEGACY) == (
                (0, RejectionCode.LINEAGE_DISABLED),)
    with pytest.raises(LineageFault):
        _refs(None, None, ["r3_recon_notices"])
    with pytest.raises(LineageFault):
        _refs(x, h, ["r3_recon_notices"], round_index=7)
    with pytest.raises(LineageFault) as caught:
        check_prior_intent_refs(
            context_mode=LINEAGE, round_input=x, handoff=h, expected_run_id="run-a",
            round_index=6, expected_policy_id=POLICY_1_ID, intent_id="c1",
            refs=["r3_recon_notices"], round_intent_ids=frozenset(),
            consumer_profile="general", consumer_has_private_inputs=False)
    assert caught.value.fault is SnapshotFault.FOREIGN_RUN
    many = _refs(x, h, ["r3_recon_notices"] + ["zz"] * 999)
    assert len(many) <= 6 and many[-1] == (5, RejectionCode.OVER_LIMIT)
    assert _refs(x, h, ["r1\n"]) == ((0, RejectionCode.MALFORMED),)
    got = _refs(x, h, ["c1", "r3_recon_notices", "r3_recon_notices", "same", "r5_export"],
                round_ids=frozenset({"same", "c1"}))
    assert got == ((0, RejectionCode.SELF), (2, RejectionCode.DUPLICATE),
                   (3, RejectionCode.SAME_ROUND), (4, RejectionCode.NOT_EXECUTED))
    assert _refs(x, h, ["r3_recon_notices", "r5_params_notices"]) == ()   # allow control


# =========================================================================== T1-13


def test_t1_13_account_lease_states_from_a_real_store(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    store = AuthContextStore(max_account_logins=5)
    origin = "https://bank.example"

    def bind(account, context_id, worker="w-1"):
        store.begin_account_login(RUN, origin, account)
        store.register(context_id, origin=origin)
        store.finish_account_login(RUN, origin, account, context_id, worker_run_id=worker)

    def verify(account, context_id, lease=300.0):
        ctx = store._contexts[context_id]
        ctx.identity_proof_id, ctx.identity_ready = f"p-{context_id}-{clock[0]}", True
        store.verify_account(RUN, origin, account, context_id, principal_id=f"u-{account}",
                             proof_id=ctx.identity_proof_id, lease_seconds=lease)

    bind("unpub", "ctx-a1")
    bind("fresh", "ctx-a2")
    verify("fresh", "ctx-a2")
    bind("expired", "ctx-a3")
    verify("expired", "ctx-a3", lease=10)
    bind("pending", "ctx-a4")
    verify("pending", "ctx-a4", lease=10)
    bind("dead", "ctx-a5")
    store._contexts["ctx-a5"].invalidated = True
    bind("released", "ctx-a6", worker="w-gone")
    store.release_unpublished_worker_logins("w-gone")
    clock[0] += 60
    store.revalidation_candidate(RUN, origin, "pending")
    rows = store.account_lease_states(RUN, [origin, origin + "/", "https://BANK.example:443"])
    assert dict((alias, state) for _, alias, state in rows) == {
        "unpub": "unpublished", "fresh": "lease_fresh", "expired": "needs_revalidate",
        "pending": "revalidation_pending", "dead": "invalidated",
    }
    assert store.account_lease_states("other-run", [origin]) == ()
    assert store.account_lease_states(RUN, ["https://other.example"]) == ()
    assert not any(cell.startswith("ctx-") for row in rows for cell in row)
    host = fx.FakeLineageHost(accounts=[(origin, f"u{n:02d}", "lease_fresh") for n in range(33)])
    state = host.exclusion_state(RUN)
    collected = collect_account_states(host, RUN, 4, (origin,), state)
    assert (len(collected.rows), collected.total, collected.omitted_count) == (32, 33, 1)
    assert (collected.run_id, collected.round_index) == (RUN, 4)
    assert collect_account_states(fx.FakeLineageHost(), RUN, 4, (origin,), state) is None


# =========================================================================== T1-14


def test_t1_14_intent_context_imports_no_persistence():
    tree = ast.parse((SRC / "intent_context.py").read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
    assert not any(n.split(".")[0] in ("sqlite3", "pathlib") or "run_db" in n for n in names)
    internal = {n.split(".")[1] for n in names if n.startswith("base_harness.")}
    assert internal <= {"types", "redaction"}


# =========================================================================== T1-15


def test_t1_15_flag_exists_but_no_input_parser_knows_it():
    with pytest.raises(ValueError, match="context_mode must be one of legacy, intent_lineage"):
        RunConstraints(context_mode="x")
    assert RunConstraints(context_mode=LINEAGE).context_mode == LINEAGE
    assert RunConstraints().context_mode == CONTEXT_MODE_LEGACY
    import subprocess

    diff = subprocess.run(
        ["git", "diff", "--quiet", fx.BASE_COMMIT, "--", "src/base_harness/run_plan.py",
         "src/base_harness/server/api.py"], cwd=ROOT)
    assert diff.returncode == 0
    for path in ("run_plan.py", "server/api.py"):
        assert "context_mode" not in (SRC / path).read_text()


def test_t1_15_http_constraints_reject_the_key_like_any_unknown_key():
    from base_harness.server import api

    assert api._parse_constraints({"max_rounds": 2}).max_rounds == 2   # allow control
    seen = set()
    for key, value in [("context_mode", v) for v in ("legacy", LINEAGE, 1, None)] + [
        ("zz_unknown_key", "legacy"),
    ]:
        with pytest.raises(api._HttpApiError) as caught:
            api._parse_constraints({key: value})
        error = caught.value
        seen.add((error.status, error.code, str(error).replace(key, "<key>")))
    assert len(seen) == 1, seen


def test_t1_15_run_plan_rejects_the_key_like_any_unknown_key(tmp_path):
    import copy

    from base_harness.run_plan import ExperimentError, load_experiment

    base = {
        "schema_version": "experiment-1", "name": "t1", "objective": "Audit {base_url}/",
        "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
        "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
        "provider_file": "prov/p.json", "output": {"dir": "out"},
    }
    path = tmp_path / "ok.json"
    path.write_text(json.dumps(base))
    assert load_experiment(path).constraints.max_rounds == 3   # allow control
    seen = set()
    for n, (key, value) in enumerate([("context_mode", v) for v in ("legacy", LINEAGE, 1, None)]
                                     + [("zz_unknown_key", "legacy")]):
        data = copy.deepcopy(base)
        data["budgets"][key] = value
        path = tmp_path / f"plan{n}.json"
        path.write_text(json.dumps(data))
        with pytest.raises(ExperimentError) as caught:
            load_experiment(path)
        seen.add(str(caught.value).replace(str(path), "<path>").replace(key, "<key>"))
    assert len(seen) == 1, seen


# =========================================================================== T1-16


W_FIXTURES = ("decide_empty", "finalize_empty", "decide_no_policy", "decide_normal",
              "worker_view_full", "worker_view_identity", "worker_view_minimal",
              "tombstone_and_fold", "decide_empty_no_policy", "finalize_empty_no_policy")


def test_t1_16_literal_lines_hash_to_pinned_values():
    lines = fx.load_wire_lines()
    assert sorted(lines, key=lambda k: int(k[2:])) == [f"W-{n}" for n in range(1, 11)]
    for key, item in lines.items():
        assert _sha(item["line"]) == item["sha256"], key
        assert "\n" not in item["line"]
    w1, w9 = json.loads(lines["W-1"]["line"]), json.loads(lines["W-9"]["line"])
    for a, b in ((w1, w9), (json.loads(lines["W-2"]["line"]), json.loads(lines["W-10"]["line"]))):
        assert {k: v for k, v in a["pinned_facts"].items() if not k.endswith("_available")} == {
            k: v for k, v in b["pinned_facts"].items() if not k.endswith("_available")}
        assert {k: v for k, v in a.items() if k != "pinned_facts"} == {
            k: v for k, v in b.items() if k != "pinned_facts"}


def test_t1_16_reference_serializer_reproduces_every_fixture_byte_for_byte():
    lines = fx.load_wire_lines()
    computed = fx.compute_fixtures()
    for name, fixture in computed.items():
        committed = fx.load_fixture(name)
        assert committed == fixture, name
        if name in W_FIXTURES:
            source = lines[fx.W_SOURCE[name]]
            assert fixture["segment"] == source["line"], name
            assert fixture["segment_sha256"] == source["sha256"]
        if name.startswith(("decide_", "finalize_")):
            ref.check_identities(json.loads(fixture["segment"]))
    assert computed["decide_partial_grant"]["segment"] == computed["decide_normal"]["segment"]


def test_t1_16_splice_keeps_the_run_invariant_prefix():
    normal = fx.load_fixture("decide_normal")["expected_user"]
    empty = fx.load_fixture("decide_empty")["expected_user"]
    cut = '"intent_ledger": '
    assert normal[: normal.index(cut)] == empty[: empty.index(cut)]
    for name in ("decide_normal", "finalize_empty"):
        payload = json.loads(fx.load_fixture(name)["expected_user"])
        assert "prior_summaries" not in payload and "executed_intent_ids" not in payload
        assert "prior_summaries_guidance" not in payload
        legacy = list(json.loads(fx.load_legacy(fx.SPLICE_LEGACY[name])["user"]))
        keys = list(payload)
        at = legacy.index("prior_summaries")
        assert keys[at: at + 9] == list(json.loads(fx.load_fixture(name)["segment"]))
        assert [k for k in keys if k not in json.loads(fx.load_fixture(name)["segment"])] == [
            k for k in legacy if k not in ("prior_summaries", "executed_intent_ids",
                                           "prior_summaries_guidance")]


def test_t1_16_compaction_fixtures_shrink_and_keep_totals():
    previous = fx.load_fixture("decide_compaction_input")["segment"]
    totals = json.loads(previous)
    for step in ("step1", "step5", "step6", "step8", "step9"):
        current = fx.load_fixture(f"decide_compacted_{step}")["segment"]
        assert len(current) < len(previous), step
        seg = json.loads(current)
        ref.check_identities(seg)
        for key in ("intent_ledger_total", "active_intent_contexts_total"):
            assert seg[key] == totals[key]
        assert seg["pinned_facts"]["test_matrix_total"] == totals["pinned_facts"][
            "test_matrix_total"]
        previous = current
    assert fx.load_fixture("decide_compacted_twice")["segment"] == previous
    ref.check_identities(json.loads(fx.load_fixture("finalize_compacted")["segment"]))


def test_t1_16_reference_matrix_examples_of_section_6_4():
    def rows(spec):
        out = []
        for verdict, profile, n in spec:
            out += [{"subject": f"s{verdict}{profile}{i:03d}", "check": "c", "profile": profile,
                     "verdict": verdict, "round": 1, "reason_code": "r", "assurance_tier": "x",
                     "intent_id": "i", "attempts": 1} for i in range(n)]
        return out

    plain_fold, omitted = ref.project_matrix(rows([("FAIL", "general", 100),
                                                   ("REVIEW", "general", 100)]))
    assert len(plain_fold) == 131 and omitted == 0
    assert plain_fold[-1] == {"fold": True, "verdict": "REVIEW", "profile": "general",
                              "count": 70}
    result, omitted = ref.project_matrix(rows([("FAIL", "general", 200)]))
    assert result[-1]["count"] == 70 and len(result) == 131
    profiles = sorted(SHARING_PROFILES)
    spec = [("FAIL", "general", 130)]
    spec += [("FAIL", p, 1) for p in profiles if p != "general"] + [("FAIL", "general", 1)]
    spec += [("REVIEW", p, 4) for p in profiles] + [("PASS", p, 5) for p in profiles]
    built = rows(spec)
    newest = tuple(f"{i:03d}" for i in range(130))
    for row in built:
        if row["profile"] == "general" and row["verdict"] == "FAIL":
            row["round"] = 9 if row["subject"].endswith(newest) else 1
    result, omitted = ref.project_matrix(built)
    plain = [r for r in result if not r.get("fold")]
    folds = [r for r in result if r.get("fold")]
    assert (len(plain), len(folds), sum(f["count"] for f in folds), omitted) == (130, 20, 65, 5)
    assert (folds[-1]["verdict"], folds[-1]["profile"]) == ("PASS", "sqli_proof")
