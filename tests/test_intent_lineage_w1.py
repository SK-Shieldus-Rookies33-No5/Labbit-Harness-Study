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

# =========================================================================== P1 (design 4.1)


def _p1_record(*, oks=1, errors=0, blocked=0, stop=StopReason.COMPLETED, error="",
               final="P1_FINAL_SENTINEL", intent_id="r5_p1", entry_seq=3):
    worker = "w-" + intent_id.replace("_", "-")
    activities = (
        *(ToolActivitySummary(f"call_ok{n}", "http_request", ToolStatus.OK, fx.SEARCH)
          for n in range(oks)),
        *(ToolActivitySummary(f"call_er{n}", "report_finding", ToolStatus.ERROR, fx.SEARCH,
                              "P1_ERROR_SENTINEL quote not found") for n in range(errors)),
        *(ToolActivitySummary(f"call_bl{n}", "http_request", ToolStatus.BLOCKED, fx.SEARCH,
                              "blocked by policy") for n in range(blocked)),
    )
    summary = IntentExecutionSummary(
        intent_id=intent_id, worker_run_id=worker, round_index=5, intent="P1_LABEL_SENTINEL",
        target=fx.SEARCH, stop_reason=stop, final_text=final, steps=3,
        tool_calls=len(activities), tool_activities=activities, tool_error_count=errors,
        error=error, transaction_ids=("call_ok0",) if oks else (), progressed=True,
    )
    return ic.build_record(
        root_run_id=RUN, round_index=5, entry_seq=entry_seq, attempt=1,
        task=fx._task(intent_id, "P1_LABEL_SENTINEL", fx.SEARCH), summary=summary,
        artifact=fx.artifact_for(summary, ("call_ok0",) if oks else ()), vulnerabilities=(),
        assurance_policy_present=True,
    )


def test_p1_1_completed_producer_with_tool_errors_is_shareable_but_not_clean():
    record = _p1_record(oks=35, errors=6)                  # pub_baseline_r3 shape
    assert (record.visibility, record.card.clean, record.error_code) == (
        Visibility.SHAREABLE, False, "tool_errors")
    x, h, *_ = fx.issue((*fx.round6_records(), record), for_round=6)
    view = _disclose(x, h, "r5_p1").view
    assert view is not None and view.clean is False and view.end == "completed"
    rendered = "\n".join(render_worker_view(view)) + repr(view)
    for sentinel in ("P1_FINAL_SENTINEL", "P1_LABEL_SENTINEL", "P1_ERROR_SENTINEL",
                     "quote not found"):
        assert sentinel not in rendered, sentinel


@pytest.mark.parametrize(("case", "kwargs", "error_code"), [
    ("only_blocked", dict(oks=0, blocked=1), ""),                 # oracle_terms_r6 shape
    ("all_errors", dict(oks=0, errors=3), "tool_errors"),
    ("max_tool_calls", dict(stop=StopReason.MAX_TOOL_CALLS), "error"),
    ("max_steps", dict(stop=StopReason.MAX_STEPS), "error"),
    ("timeout", dict(stop=StopReason.TIMEOUT), "error"),
    ("model_error", dict(stop=StopReason.MODEL_ERROR), "error"),
    ("summary_error", dict(error="late"), "error"),
    ("empty_final", dict(final="  "), ""),
])
def test_p1_2_and_p1_3_ineligible_producers_stay_not_clean(case, kwargs, error_code):
    record = _p1_record(**kwargs)
    assert (record.visibility, record.card.clean, record.error_code) == (
        Visibility.NOT_CLEAN, False, error_code), case
    x, h, *_ = fx.issue((*fx.round6_records(), record), for_round=6)
    disclosure = _disclose(x, h, "r5_p1")
    assert disclosure.rejection is RejectionCode.PRODUCER_NOT_CLEAN and disclosure.view is None
    assert _disclose(x, h, "r3_recon_notices").view is not None      # allow control


def test_p1_4_a_clean_completion_is_unchanged():
    record = _p1_record(oks=2)
    assert (record.visibility, record.card.clean, record.error_code) == (
        Visibility.SHAREABLE, True, "")
    x, h, *_ = fx.issue((*fx.round6_records(), record), for_round=6)
    assert _disclose(x, h, "r5_p1").view.clean is True


def _counted_record(*, calls, errors, result_calls=None):
    """A completed producer whose call counts are set directly and whose activity tuple is
    empty: the shape where activity rows are missing rather than absent."""
    summary = IntentExecutionSummary(
        intent_id="r5_p1", worker_run_id="w-r5-p1", round_index=5, intent="P1_LABEL_SENTINEL",
        target=fx.SEARCH, stop_reason=StopReason.COMPLETED, final_text="P1_FINAL_SENTINEL",
        steps=3, tool_calls=calls, tool_activities=(), tool_error_count=errors, error="",
        transaction_ids=(), progressed=True,
    )
    artifact = fx.artifact_for(summary)
    if result_calls is not None:
        artifact = replace(artifact, result=replace(artifact.result, tool_calls=result_calls))
    return ic.build_record(
        root_run_id=RUN, round_index=5, entry_seq=3, attempt=1,
        task=fx._task("r5_p1", "P1_LABEL_SENTINEL", fx.SEARCH), summary=summary,
        artifact=artifact, vulnerabilities=(), assurance_policy_present=True,
    )


@pytest.mark.parametrize(("case", "kwargs", "error_code"), [
    ("four_calls_four_errors", dict(calls=4, errors=4), "tool_errors"),   # Astra iter1 #4
    ("calls_without_rows", dict(calls=4, errors=0), ""),
    ("result_counts_calls", dict(calls=0, errors=0, result_calls=2), ""),
])
def test_p1_6_missing_activity_rows_never_grant_disclosure(case, kwargs, error_code):
    record = _counted_record(**kwargs)
    assert (record.visibility, record.card.clean, record.error_code) == (
        Visibility.NOT_CLEAN, False, error_code), case
    x, h, *_ = fx.issue((*fx.round6_records(), record), for_round=6)
    disclosure = _disclose(x, h, "r5_p1")
    assert disclosure.rejection is RejectionCode.PRODUCER_NOT_CLEAN and disclosure.view is None
    assert _disclose(x, h, "r3_recon_notices").view is not None      # allow control


def test_p1_6_genuine_zero_call_producer_stays_shareable_and_clean():
    record = _counted_record(calls=0, errors=0)
    assert (record.visibility, record.card.clean, record.error_code) == (
        Visibility.SHAREABLE, True, "")
    x, h, *_ = fx.issue((*fx.round6_records(), record), for_round=6)
    disclosure = _disclose(x, h, "r5_p1")
    assert disclosure.rejection is None and disclosure.view is not None
    assert disclosure.view.clean is True


def test_p1_5_the_record_validator_enforces_the_split():
    shareable_errors = _p1_record(oks=2, errors=1)
    clean = _p1_record(oks=2)
    not_clean = _p1_record(stop=StopReason.MAX_STEPS)
    with pytest.raises(LineageContractError, match="clean record is SHAREABLE"):
        replace(not_clean, card=replace(not_clean.card, clean=True), error_code="")
    with pytest.raises(LineageContractError, match="no error code but tool_errors"):
        replace(shareable_errors, error_code="error")
    with pytest.raises(LineageContractError, match="clean record has no error code"):
        replace(clean, error_code="tool_errors")
    # Allow pairs: the new combination and the unchanged ones construct.
    assert replace(clean, card=replace(clean.card, clean=False), error_code="tool_errors")
    assert replace(not_clean, error_code="tool_errors")
    assert ic.artifact_disclosable(None, replace(fx.R5_SUMMARY)) is False
    # artifact_clean (the recovery-completion check; depends_on readiness moved to
    # dependency_unmet_reason in BUG-15) is untouched by the split.
    errored = replace(fx.R5_SUMMARY, tool_error_count=1)
    assert ic.artifact_clean(fx.artifact_for(errored)) is False
    assert ic.artifact_disclosable(fx.artifact_for(errored), errored) is True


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


def test_t1_6f_incomplete_index_suppresses_free_text_and_keeps_identifiers():
    # Design 2.3 (amends R14): a coverage gap suppresses free text (P0-3) but no longer
    # tombstones a record whose identifiers are closed-grammar tokens with no known match (P0-1).
    full, *_ = _round6()
    round_input, handoff, *_ = _round6(host=fx.FakeLineageHost(complete=False))
    assert round_input.exclusion.epoch.complete is False
    assert not any(record.redacted for record in round_input.snapshot.records)
    assert [r.card.intent_id for r in round_input.snapshot.records] == [
        "r3_recon_notices", "r5_params_notices", "r5_export"]
    # Exact counts: r3 label, subject and its policy_blocked code; r5 label, subject and the
    # check and reason of its one outcome fact; r5_export its label.
    assert [r.card.suppressed - f.card.suppressed for r, f in zip(
        round_input.snapshot.records, full.snapshot.records, strict=True)] == [3, 4, 1]
    for record in round_input.snapshot.records:
        assert (record.card.label, record.card.subject, record.detail_text) == ("", "", "")
    assert [r.detail_omitted_bytes for r in round_input.snapshot.records] == [23, 27, 0]
    r3, r5, _ = round_input.snapshot.records
    assert r3.card.blockers == (("policy_blocked", "other"),)
    assert [(f.check, f.reason_code) for f in r5.outcomes] == [("other", "other")]
    # Identifiers survive: pointers, edges and the worker run ID.
    assert [p.reference_id for p in r5.pointers] == [p.reference_id for p in
                                                     full.snapshot.records[1].pointers]
    assert r5.edges == full.snapshot.records[1].edges and r5.worker_run_id == "w-9f0c"
    view = _disclose(round_input, handoff, "r5_params_notices").view
    assert view is not None and view.intent_id == "r5_params_notices"
    assert classify_own_id("fresh_r7_probe", exclusion=round_input.exclusion,
                           final_ids=frozenset()) is None
    text = _emitted(round_input, handoff, ("r5_params_notices",))
    for value in ("Listed the notices API.", "Parameter q is a candidate.", "recon of notices",
                  "UNVERIFIED_CANDIDATE"):
        assert value not in text, value


_GAP_SECRET = "zq7secret"


def _gap_host(**kw):
    return fx.FakeLineageHost(complete=False, secrets=(_GAP_SECRET,), **kw)


def test_p0_2_a_known_secret_is_still_excluded_under_a_coverage_gap():
    host = _gap_host()
    state = host.exclusion_state(RUN)
    # Own IDs: the secret excludes, a fresh ID is admitted (paired allow).
    assert classify_own_id(f"probe_{_GAP_SECRET}_r7", exclusion=state,
                           final_ids=frozenset()) is RejectionCode.ID_EXCLUDED
    assert classify_own_id("probe_fresh_r7", exclusion=state, final_ids=frozenset()) is None
    summary = replace(fx.R3_SUMMARY, intent_id="r4_gap", round_index=4, worker_run_id="w-gap")
    record = ic.build_record(
        root_run_id=RUN, round_index=4, entry_seq=0, attempt=1,
        task=fx._task("r4_gap", f"recon {_GAP_SECRET}", fx.ORIGIN + "/api/x"), summary=summary,
        artifact=fx.artifact_for(summary, ("call_4", f"call_{_GAP_SECRET}")),
        vulnerabilities=(), assurance_policy_present=True)
    secret_id = ic.build_record(
        root_run_id=RUN, round_index=4, entry_seq=1, attempt=1,
        task=fx._task(f"r4_{_GAP_SECRET}", "x", fx.ORIGIN + "/api/y"),
        summary=replace(summary, intent_id=f"r4_{_GAP_SECRET}", worker_run_id="w-gap2"),
        artifact=fx.artifact_for(replace(summary, intent_id=f"r4_{_GAP_SECRET}",
                                         worker_run_id="w-gap2"), ("call_9",)),
        vulnerabilities=(), assurance_policy_present=True)
    projected = ic.reproject(record, state)
    assert not projected.redacted and projected.card.intent_id == "r4_gap"
    assert [p.reference_id for p in projected.pointers] == ["call_4"]
    assert dict((o.reference_kind, o.count) for o in projected.pointers_omitted)[
        ReferenceKind.TRANSACTION] == 1
    assert projected.card.label == ""                       # suppressed and counted
    assert projected.card.suppressed >= 1
    assert ic.reproject(secret_id, state).redacted          # a known match still tombstones
    x, h, *_ = fx.issue((record, secret_id), for_round=5, host=host)
    assert _GAP_SECRET not in _emitted(x, h, ("r4_gap",))
    assert _disclose(x, h, "r4_gap").view is not None


@pytest.mark.parametrize("value", [
    "has space", "x" * 129, "ünïcode_id", "tab\tvalue", "ctx-12", "ok_token",
    f"a_{_GAP_SECRET}", f"free text {_GAP_SECRET}",
])
@pytest.mark.parametrize("complete", [True, False])
def test_p0_4_excluded_identifier_is_strict_outside_the_closed_grammar(value, complete):
    host = fx.FakeLineageHost(complete=complete, secrets=(_GAP_SECRET,), context_ids={"ctxq"})
    state = host.exclusion_state(RUN)
    if ic.SAFE_TOKEN.fullmatch(value):
        # Closed grammar: None (gap) does not exclude; a hit or a handle does.
        expect = bool(_GAP_SECRET in value or "ctx-" in value)
        assert state.excluded_identifier(value) is expect
        assert state.excluded(value) is (expect or not complete)
    else:
        assert state.excluded_identifier(value) is state.excluded(value)
        assert state.excluded_identifier(value) is (not complete or _GAP_SECRET in value)
    assert state.excluded_identifier("") is False
    assert state.excluded_identifier("my_ctxq_id") is True     # an ever-registered context ID
    with pytest.raises(LineageContractError, match="excluded_identifier"):
        state.excluded_identifier(None)


@pytest.mark.parametrize("secrets", [0, 1, 65_536])
@pytest.mark.parametrize("complete", [True, False])
def test_p0_5_coverage_state_alone_never_makes_a_fresh_id_inadmissible(secrets, complete):
    host = fx.FakeLineageHost(complete=complete,
                              secrets=tuple(f"sec{n:06d}" for n in range(secrets)))
    state = host.exclusion_state(RUN)
    assert classify_own_id("fresh_live_r9", exclusion=state, final_ids=frozenset()) is None
    record = fx.synthetic_record(4, 0, intent_id="fresh_live_r4")
    assert not ic.reproject(record, state).redacted
    # Paired deny: the same fresh ID is excluded once it carries a registered value.
    if secrets:
        assert classify_own_id("fresh_sec000000_r9", exclusion=state,
                               final_ids=frozenset()) is RejectionCode.ID_EXCLUDED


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
    # Design 4.1: a tool error alone no longer makes a producer NOT_CLEAN; a stop other than
    # completed does.
    not_clean_summary = replace(fx.R3_SUMMARY, intent_id="r5_failed", round_index=5,
                                worker_run_id="w-5fail", tool_error_count=1,
                                stop_reason=StopReason.MAX_TOOL_CALLS)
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
    inputs_summary = replace(fx.R3_SUMMARY, intent_id="p_inputs", round_index=5,
                             worker_run_id="w-in")
    with_inputs = build_entry_record(
        root_run_id=RUN, round_index=5, entry_seq=3, attempt=1,
        task=replace(fx._task("p_inputs", "x", fx.SEARCH), inputs=("doc1",)),
        skip_kind=SkipKind.NONE, reason_code="", summary=inputs_summary,
        artifact=fx.artifact_for(inputs_summary), vulnerabilities=(),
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
            ToolActivitySummary("call_4", "http_request", ToolStatus.OK),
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


RUN_PLAN_EXPORT_HUNK = [
    "+        # Like to_jsonable: additive opt-in fields stay out of the export at their default, so",  # noqa: E501
    "+        # a loaded plan still round-trips through this module's unchanged parser.",
    "+        for item in dataclasses.fields(self.constraints):",
    "+            if item.metadata.get(\"omit_default\") and c.get(item.name, item) == item.default:",  # noqa: E501
    "+                c.pop(item.name)",
]


def test_t1_15_flag_exists_and_only_the_enabling_branch_reaches_the_parsers():
    # Wave 3 enabling commit (RFC v6 sections 8 and 9.4, INT-2): before it no parser knew the
    # key (checked on the parent commit); after it the only parser change since 298520b, beside
    # the W1 export hunk, is the context_mode enum branch of each parser.
    with pytest.raises(ValueError, match="context_mode must be one of legacy, intent_lineage"):
        RunConstraints(context_mode="x")
    assert RunConstraints(context_mode=LINEAGE).context_mode == LINEAGE
    assert RunConstraints().context_mode == CONTEXT_MODE_LEGACY
    import subprocess

    def changed(path: str, *revs: str) -> list[str]:
        out = subprocess.run(
            ["git", "diff", "-U0", *(revs or (fx.BASE_COMMIT,)), "--", path],
            cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
        return [line for line in out if line[:1] in "+-" and line[:3] not in ("+++", "---")]

    # Up to the parent of the run-plan `--context-mode` commit the parser diff is exactly the
    # enabling branch; that commit (an intentional CLI override, not a parser change of the
    # lineage work) is pinned by its own hunk, and nothing else has touched run_plan.py since.
    assert changed("src/base_harness/run_plan.py", fx.BASE_COMMIT, f"{RUN_PLAN_CLI_COMMIT}^") == (
        ["+    CONTEXT_MODES,"] + RUN_PLAN_EXPORT_HUNK + RUN_PLAN_ENABLING_HUNK)
    assert changed(
        "src/base_harness/run_plan.py", f"{RUN_PLAN_CLI_COMMIT}^", RUN_PLAN_CLI_COMMIT,
    ) == RUN_PLAN_CLI_HUNK
    assert changed("src/base_harness/run_plan.py", RUN_PLAN_CLI_COMMIT) == []
    assert changed("src/base_harness/server/api.py") == API_ENABLING_HUNK


RUN_PLAN_ENABLING_HUNK = [
    '-        top.get("budgets", {}), "$.budgets", optional=(*_BUDGET_RANGES, "stop_on_worker_failure")',  # noqa: E501
    '+        top.get("budgets", {}),',
    '+        "$.budgets",',
    '+        optional=(*_BUDGET_RANGES, "stop_on_worker_failure", "context_mode"),',
    '+    if "context_mode" in b:',
    "+        # RFC v6 section 8: an enum string only; the fixed message never echoes the value.",
    '+        if type(b["context_mode"]) is not str or b["context_mode"] not in CONTEXT_MODES:',
    '+            raise r.fail("$.budgets.context_mode", "must be one of " + ", ".join(CONTEXT_MODES))',  # noqa: E501
    '+        budget["context_mode"] = b["context_mode"]',
]
# fabffc6 "feat(run-plan): add --context-mode override to run-plan check/run".
RUN_PLAN_CLI_COMMIT = "fabffc6ad1758434630e14d467bbb74a7fabd5af"
RUN_PLAN_CLI_HUNK = [
    "+    context_mode: str | None = None,",
    "-    The two keyword arguments are the command-line overrides (`--llm-admission`,",
    "-    `--pentest-oracle-python`); each replaces the JSON value before validation.",
    "+    The keyword arguments are the command-line overrides (`--llm-admission`,",
    "+    `--pentest-oracle-python`, `--context-mode`); each replaces the JSON value before",
    "+    validation.",
    "+        context_mode=context_mode,",
    "+    context_mode: str | None = None,",
    '-    if "context_mode" in b:',
    "+    # `--context-mode` replaces the JSON value before validation, like `--llm-admission`.",
    '+    has_mode, mode_value, mode_path = context_mode is not None, context_mode, "--context-mode"',  # noqa: E501
    '+    if not has_mode and "context_mode" in b:',
    '+        # A JSON null is a declared value and is refused below, not read as "absent".',
    '+        has_mode, mode_value, mode_path = True, b["context_mode"], "$.budgets.context_mode"',
    "+    if has_mode:",
    '-        if type(b["context_mode"]) is not str or b["context_mode"] not in CONTEXT_MODES:',
    '-            raise r.fail("$.budgets.context_mode", "must be one of " + ", ".join(CONTEXT_MODES))',  # noqa: E501
    '-        budget["context_mode"] = b["context_mode"]',
    "+        if type(mode_value) is not str or mode_value not in CONTEXT_MODES:",
    '+            raise r.fail(mode_path, "must be one of " + ", ".join(CONTEXT_MODES))',
    '+        budget["context_mode"] = mode_value',
    "+        p.add_argument(",
    '+            "--context-mode", choices=CONTEXT_MODES, default=None,',
    '+            help=("플래너·워커 컨텍스트 구성 방식 (JSON budgets.context_mode보다 우선; "',
    '+                  "생략 시 JSON 값 또는 legacy; 환경 변수 없음)"),',
    "+        )",
    "+            context_mode=args.context_mode,",
]
API_ENABLING_HUNK = [
    "+    CONTEXT_MODES,",
    '+        "context_mode",',
    '+    if "context_mode" in raw:',
    "+        # RFC v6 section 8: an enum string only; the fixed message never echoes the value.",
    '+        if type(raw["context_mode"]) is not str or raw["context_mode"] not in CONTEXT_MODES:',
    "+            raise _HttpApiError(",
    "+                HTTPStatus.BAD_REQUEST,",
    '+                "invalid_constraints",',
    '+                "context_mode must be one of " + ", ".join(CONTEXT_MODES),',
    "+            )",
    '+        kwargs["context_mode"] = raw["context_mode"]',
]
# Iter53 added pi_compaction to the enum after the two modes of section 8.
CONTEXT_MODE_ERROR = "context_mode must be one of legacy, intent_lineage, pi_compaction"
REJECTED_MODES = (None, 0, 1, True, "unknown", "LEGACY", "intent_lineage ", ["legacy"])


def test_t1_15_http_constraints_accept_exactly_the_two_modes():
    from base_harness.server import api

    assert api._parse_constraints({"max_rounds": 2}).max_rounds == 2   # allow control
    assert api._parse_constraints({}).context_mode == CONTEXT_MODE_LEGACY
    assert api._parse_constraints({"context_mode": "legacy"}).context_mode == CONTEXT_MODE_LEGACY
    assert api._parse_constraints({"context_mode": LINEAGE}).context_mode == LINEAGE
    for value in REJECTED_MODES:
        with pytest.raises(api._HttpApiError) as caught:
            api._parse_constraints({"context_mode": value})
        error = caught.value
        assert (error.status, error.code, str(error)) == (400, "invalid_constraints",
                                                          CONTEXT_MODE_ERROR), value
    # Any other unknown key is still rejected by the unknown-field check.
    with pytest.raises(api._HttpApiError) as caught:
        api._parse_constraints({"zz_unknown_key": "legacy"})
    assert caught.value.code == "unknown_field"
    assert "context_mode" not in api._CONSTRAINT_NONNEG_INTS


def test_t1_15_run_plan_accepts_exactly_the_two_modes(tmp_path):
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
    default = load_experiment(path)
    assert default.constraints.max_rounds == 3   # allow control
    assert default.constraints.context_mode == CONTEXT_MODE_LEGACY
    assert "context_mode" not in default.to_dict()["budgets"]
    for n, value in enumerate(("legacy", LINEAGE)):
        data = copy.deepcopy(base)
        data["budgets"]["context_mode"] = value
        path = tmp_path / f"mode{n}.json"
        path.write_text(json.dumps(data))
        cfg = load_experiment(path)
        assert cfg.constraints.context_mode == value
        assert ("context_mode" in cfg.to_dict()["budgets"]) is (value == LINEAGE)
    for n, value in enumerate(REJECTED_MODES):
        data = copy.deepcopy(base)
        data["budgets"]["context_mode"] = value
        path = tmp_path / f"bad{n}.json"
        path.write_text(json.dumps(data))
        with pytest.raises(ExperimentError) as caught:
            load_experiment(path)
        assert str(caught.value) == f"{path}: $.budgets.context_mode: must be one of legacy, intent_lineage, pi_compaction"  # noqa: E501
    data = copy.deepcopy(base)
    data["budgets"]["zz_unknown_key"] = "legacy"
    path = tmp_path / "unknown.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ExperimentError, match="unknown field"):
        load_experiment(path)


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



# =========================================================================== Wave 1 review
# Regression tests for the 12 findings of Astra's adversarial Wave 1 review of a5b293a. Each
# rejection is paired with an allow control; each repro was observed failing before the fix.


def _baseline_fields(class_name: str) -> set[str]:
    """Field names of a types.py dataclass at the entry-gate commit (from git, not from code)."""
    import ast
    import subprocess

    source = subprocess.run(
        ["git", "show", f"{fx.BASE_COMMIT}:src/base_harness/types.py"], cwd=ROOT,
        capture_output=True, text=True, check=True).stdout
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return {item.target.id for item in node.body if isinstance(item, ast.AnnAssign)}
    raise AssertionError(class_name)


@pytest.mark.parametrize("name", ["bank-full-checklist-gpt-6-2-sol-oracle",
                                  "bank-full-checklist-basalt-qwen4-oracle"])
def test_review_f1_checked_in_experiment_export_round_trips(tmp_path, name):
    import copy

    from base_harness.run_plan import ExperimentError, load_experiment

    cfg = load_experiment(ROOT / "experiments" / f"{name}.json")
    doc = cfg.to_dict()
    assert "context_mode" not in doc["budgets"]
    # Baseline-key control: every exported budget key is a RunConstraints field of 298520b.
    assert set(doc["budgets"]) <= _baseline_fields("RunConstraints")
    path = tmp_path / "exported.json"
    path.write_text(json.dumps(doc))
    assert load_experiment(path).to_dict() == doc                  # load -> to_dict -> load
    # Since the Wave 3 enabling commit the parser knows the key: an explicit legacy value loads
    # and exports exactly as the document without it; an invalid value is still rejected.
    gated = copy.deepcopy(doc)
    gated["budgets"]["context_mode"] = CONTEXT_MODE_LEGACY
    path.write_text(json.dumps(gated))
    assert load_experiment(path).to_dict() == doc
    gated["budgets"]["context_mode"] = "unknown"
    path.write_text(json.dumps(gated))
    with pytest.raises(ExperimentError):
        load_experiment(path)
    # An opt-in value is not dropped silently by the export.
    lineage = replace(cfg, constraints=replace(cfg.constraints, context_mode=LINEAGE))
    assert lineage.to_dict()["budgets"]["context_mode"] == LINEAGE
    errors = replace(cfg, constraints=replace(cfg.constraints, max_consecutive_planner_errors=2))
    assert errors.to_dict()["budgets"]["max_consecutive_planner_errors"] == 2


def _r5_kwargs(**changes):
    base = dict(root_run_id=RUN, round_index=5, entry_seq=0, attempt=1,
                task=fx.R5_PARAMS_LINEAGE, vulnerabilities=(), assurance_policy_present=True)
    base.update(changes)
    return base


def test_review_f2_source_objects_must_name_one_attempt():
    errored = replace(fx.R5_SUMMARY, error="worker crashed", stop_reason=StopReason.MODEL_ERROR)
    foreign_clean = fx.artifact_for(fx.R3_SUMMARY, ("call_4",))      # round 3, w-77aa, clean
    assert ic.artifact_clean(foreign_clean)
    store = IntentContextStore(RUN, POLICY_1, True)
    bad = {
        "foreign artifact": dict(summary=errored, artifact=foreign_clean),
        "artifact of another worker": dict(
            summary=fx.R5_SUMMARY,
            artifact=replace(fx.artifact_for(fx.R5_SUMMARY), worker_run_id="w-other")),
        "artifact summary of another attempt": dict(
            summary=fx.R5_SUMMARY,
            artifact=replace(fx.artifact_for(fx.R5_SUMMARY),
                             summary=replace(fx.R5_SUMMARY, round_index=4))),
        "summary of another round": dict(
            summary=replace(fx.R5_SUMMARY, round_index=4),
            artifact=fx.artifact_for(replace(fx.R5_SUMMARY, round_index=4))),
        "summary of another intent": dict(
            summary=replace(fx.R5_SUMMARY, intent_id="r5_export"),
            artifact=fx.artifact_for(fx.R5_SUMMARY)),
    }
    for case, sources in bad.items():
        with pytest.raises(LineageContractError):
            ic.build_record(**_r5_kwargs(**sources))
        with pytest.raises(LineageContractError):
            build_entry_record(**_r5_kwargs(skip_kind=SkipKind.NONE, reason_code="", **sources))
        assert len(store) == 0, case
    private_task = replace(fx.R5_PARAMS_LINEAGE, inputs=("doc1",))
    with pytest.raises(LineageContractError):
        build_entry_record(**_r5_kwargs(task=private_task, skip_kind=SkipKind.NONE,
                                        reason_code="", summary=errored, artifact=foreign_clean))
    with pytest.raises(LineageContractError):   # a skipped attempt carries no worker sources
        build_entry_record(**_r5_kwargs(skip_kind=SkipKind.UNSTARTED, reason_code="budget",
                                        summary=fx.R5_SUMMARY, artifact=None))
    # Allow control: the attempt's own artifact; selectors are its own keys under its worker.
    own = ic.build_record(**_r5_kwargs(summary=fx.R5_SUMMARY,
                                       artifact=fx.artifact_for(fx.R5_SUMMARY, ("call_17",))))
    assert own.visibility is Visibility.SHAREABLE and own.error_code == ""
    assert {(p.owner_worker_run_id, p.reference_id) for p in own.pointers
            if p.reference_kind is ReferenceKind.TRANSACTION} == {("w-9f0c", "call_17")}
    # An engine-enriched summary that reports an error is not clean, whatever the artifact says.
    enriched = ic.build_record(**_r5_kwargs(summary=replace(fx.R5_SUMMARY, error="late"),
                                            artifact=fx.artifact_for(fx.R5_SUMMARY)))
    assert (enriched.visibility, enriched.card.clean, enriched.error_code) == (
        Visibility.NOT_CLEAN, False, "error")
    x, h, *_ = fx.issue((fx.round6_records()[0], enriched), for_round=6)
    assert _disclose(x, h, "r5_params_notices").rejection is RejectionCode.PRODUCER_NOT_CLEAN
    assert _disclose(x, h, "r3_recon_notices").view is not None
    with pytest.raises(LineageContractError, match="no error code"):
        replace(own, error_code="error")


def _labelled(intent_id="r4_probe"):
    return fx.synthetic_record(4, 0, intent_id=intent_id)   # label "work r4_probe"


def test_review_f3_projection_is_bound_to_the_run_and_rechecked_at_issue():
    record = _labelled()
    other_run = fx.FakeLineageHost(run_id="run-other").exclusion_state("run-other")
    store = IntentContextStore(RUN, POLICY_1, True)
    with pytest.raises(LineageFault) as caught:
        ic.reproject(record, other_run)
    assert caught.value.fault is SnapshotFault.EXCLUSION
    with pytest.raises(LineageFault):
        ic.append_projected(store, (record,), other_run)
    with pytest.raises(LineageFault):
        store.issue_round_input(for_round=5, exclusion=other_run, accounts=None)
    assert len(store) == 0

    host = fx.FakeLineageHost(context_ids={"work r4"})
    real = host.exclusion_state(RUN)
    # A same-run state with the same epoch values that excludes nothing (a substitution).
    forged = ExclusionState(RUN, real.epoch, frozenset({"unrelated"}), lambda text: False)
    ic.append_projected(store, (record,), forged)
    direct = IntentContextStore(RUN, POLICY_1, True)
    direct.append_sealed((record,), real.epoch)          # low level: an unchecked epoch claim
    for target in (store, direct):
        issued = target.issue_round_input(for_round=5, exclusion=real, accounts=None)
        card = issued.snapshot.records[0].card
        assert (card.label, card.suppressed) == ("", 1)
        assert "work r4_probe" not in ref.dumps(ref.segment(issued, decide=False))
    # Positive control: a genuinely equivalent fresh read gives the same bytes and snapshot.
    proper = IntentContextStore(RUN, POLICY_1, True)
    ic.append_projected(proper, (record,), real)
    first = proper.issue_round_input(for_round=5, exclusion=real, accounts=None)
    again = proper.issue_round_input(for_round=5, exclusion=host.exclusion_state(RUN),
                                     accounts=None)
    assert again.snapshot.snapshot_id == first.snapshot.snapshot_id
    assert first.snapshot.records == issued.snapshot.records
    # A stale state (older than one the store already met) is refused; the newer one works.
    host.register("late-id")
    newer = host.exclusion_state(RUN)
    proper.issue_round_input(for_round=5, exclusion=newer, accounts=None)
    with pytest.raises(LineageFault) as caught:
        proper.issue_round_input(for_round=5, exclusion=real, accounts=None)
    assert caught.value.fault is SnapshotFault.EXCLUSION
    proper.issue_round_input(for_round=5, exclusion=host.exclusion_state(RUN), accounts=None)


def _seventeen_outcomes():
    """16 model FAILs, one host PASS (finding 16) and one more model FAIL (finding 17)."""
    worker, target = "w-many", fx.SEARCH
    task = fx._task("r4_many", "many", target)
    findings = [
        Finding(check=f"m{n:02d}", verdict=Verdict.FAIL, title="t", target=target,
                rationale="r", reason_code="MODEL")
        for n in range(16)
    ] + [
        Finding(check="hostcheck", verdict=Verdict.PASS, title="t", target=target,
                rationale="r", reason_code="BLOCKED_BY_WAF_X"),
        Finding(check="m17", verdict=Verdict.FAIL, title="t", target=target, rationale="r",
                reason_code="BLOCKED_BY_WAF_Z"),
    ]
    summary = IntentExecutionSummary(
        intent_id="r4_many", worker_run_id=worker, round_index=4, intent="many",
        target=target, stop_reason=StopReason.COMPLETED, final_text="done", steps=1,
        tool_calls=1, findings=tuple(findings),
    )
    vulns = [
        fx.vulnerability("r4_many", worker, finding, fx.assessed(worker, n) if n == 16
                         else fx.assessed(worker, n, tier="llm_assessed", kind="model"), number=n)
        for n, finding in enumerate(findings)
    ]
    return ic.build_record(
        root_run_id=RUN, round_index=4, entry_seq=0, attempt=1, task=task, summary=summary,
        artifact=fx.artifact_for(summary), vulnerabilities=vulns, assurance_policy_present=True,
    )


def test_review_f9_card_priority_is_independent_of_the_record_cap():
    record = _seventeen_outcomes()
    assert [f.finding_index for f in record.outcomes] == list(range(16))   # 16 FAILs, view order
    assert record.outcomes_omitted == 2
    card = record.card
    assert [f.finding_index for f in card.outcomes] == [16, 0, 1, 2, 3, 4, 5, 6]   # host first
    assert card.outcomes[0].check == "hostcheck" and card.outcomes_omitted == 18 - 8
    assert 16 not in {f.finding_index for f in record.outcomes}
    # Outcome blockers come from emitted facts only: finding 16 (card) yes, finding 17 no.
    assert ("waf", "BLOCKED_BY_WAF_X") in card.blockers
    assert all(code != "BLOCKED_BY_WAF_Z" for _, code in card.blockers)


def _with_label(record, label):
    return replace(record, card=replace(record.card, label=label))


def test_review_f4_exemptions_follow_source_field_and_visibility():
    host = fx.FakeLineageHost(context_ids={"document work", "hostcheck", "permission_denied"})
    state = host.exclusion_state(RUN)
    public = _with_label(_labelled(), ic.PRIVATE_LABEL)    # data that spells the marker
    projected = ic.reproject(public, state)
    assert (projected.card.label, projected.card.suppressed) == ("", 1)
    private = ic.reproject(fx.private_record(), state)     # the fixed marker of a private record
    assert (private.card.label, private.card.suppressed, private.visibility) == (
        ic.PRIVATE_LABEL, 0, Visibility.PRIVATE_DOCUMENT)
    # A card-only outcome is checked on its own, not looked up in the record's rows.
    many = ic.reproject(_seventeen_outcomes(), state)
    assert many.card.outcomes[0].check == "other"
    assert "hostcheck" not in ref.dumps(ref.card_json(many))
    # Blocker codes: a data tool name spelled like a fixed code is data; the fixed rows stay.
    blocked = fx.synthetic_record(4, 0, blocked_tools=("permission_denied",))
    assert ("policy_blocked", "permission_denied") in blocked.card.blockers
    assert ("policy_blocked", "other") in ic.reproject(blocked, state).card.blockers
    denied = fx.synthetic_record(4, 1, skip=SkipKind.NOT_ADMITTED, skip_reason="permission_denied")
    assert ic.reproject(denied, state).card.blockers == (
        ("permission_denied", "permission_denied"),)
    # Tombstones keep their visibility; a private tombstone still answers producer_private.
    host.register("w-doc")
    tomb = ic.reproject(fx.private_record(), host.exclusion_state(RUN))
    assert tomb.redacted and tomb.visibility is Visibility.PRIVATE_DOCUMENT


def test_review_f5_account_rows_are_checked_under_the_issuing_state():
    rows = [(fx.ORIGIN, "alice", "lease_fresh"), (fx.ORIGIN, "bob", "lease_fresh"),
            ("https://other.example", "carol", "lease_fresh")]
    host = fx.FakeLineageHost(accounts=rows)
    store = IntentContextStore(RUN, POLICY_1, True)
    stale = collect_account_states(host, RUN, 1, (fx.ORIGIN,), host.exclusion_state(RUN))
    assert [row.account for row in stale.rows] == ["alice", "bob", "carol"]
    host.register("alice", "other.example")     # an alias and an origin, after the read
    state = host.exclusion_state(RUN)
    issued = store.issue_round_input(for_round=1, exclusion=state, accounts=stale)
    assert [row.account for row in issued.accounts.rows] == ["bob"]
    assert (issued.accounts.total, issued.accounts.omitted_count) == (3, 2)
    facts = ref.dumps(ref.pinned_facts(issued, decide=True))
    assert "alice" not in facts and "other.example" not in facts and "bob" in facts
    # Independently constructed rows with an excluded alias cannot be bound into an input.
    snapshot = issued.snapshot

    def construct(account):
        accounts = AccountStates(RUN, 1, (ic.AccountStateRow(fx.ORIGIN, account, "lease_fresh"),),
                                 1, 0)
        binding = ic.compute_binding(
            run_id=RUN, round_index=1, policy_id=POLICY_1_ID, assurance_policy_present=True,
            epoch=state.epoch, snapshot_id=snapshot.snapshot_id,
            membership=issued.membership, accounts=accounts)
        return LineageRoundInput(RUN, 1, POLICY_1_ID, True, state, issued.membership, snapshot,
                                 accounts, binding)

    with pytest.raises(LineageContractError, match="excluded"):
        construct("alice")
    assert construct("bob").accounts.rows[0].account == "bob"      # allow control


def _unchecked(record, **changes):
    """A record object that skipped its constructor (only reachable by bypassing Python)."""
    out = object.__new__(type(record))
    for item in dataclasses.fields(record):
        object.__setattr__(out, item.name, changes.get(item.name, getattr(record, item.name)))
    return out


def _direct_input(records, policy, for_round=6):
    host = fx.FakeLineageHost()
    state = host.exclusion_state(RUN)
    workers = tuple(r.worker_run_id for r in records)
    snapshot = IntentContextSnapshot(
        RUN, for_round, policy, state.epoch, tuple(records), workers,
        ic._snapshot_id(RUN, for_round, policy.policy_id, state.epoch, tuple(records)))
    membership = snapshot.membership()
    round_input = LineageRoundInput(
        RUN, for_round, policy.policy_id, True, state, membership, snapshot, None,
        ic.compute_binding(run_id=RUN, round_index=for_round, policy_id=policy.policy_id,
                           assurance_policy_present=True, epoch=state.epoch,
                           snapshot_id=snapshot.snapshot_id, membership=membership,
                           accounts=None))
    handoff = freeze_handoff(round_input, run_id=RUN, round_index=for_round,
                             policy_id=policy.policy_id, assurance_policy_present=True,
                             journal_membership=membership, exclusion=state)
    return round_input, handoff


def test_review_f6_private_profiles_are_never_shareable():
    recon = fx.round6_records()[0]
    assert recon.visibility is Visibility.SHAREABLE and recon.profile_id == "general"
    for visibility in (Visibility.SHAREABLE, Visibility.NOT_CLEAN):
        with pytest.raises(LineageContractError, match="SHARING_PROFILES"):
            replace(recon, profile_id="document_reader", visibility=visibility, card=replace(
                recon.card, profile_id="document_reader", visibility=visibility,
                clean=visibility is Visibility.SHAREABLE))
    skipped = fx.round6_records()[2]
    with pytest.raises(LineageContractError, match="SHARING_PROFILES"):
        replace(skipped, profile_id="document_reader",
                card=replace(skipped.card, profile_id="document_reader"))
    # Disclosure refuses independently of the constructor and of a custom policy grant.
    forged = _unchecked(recon, profile_id="document_reader",
                        card=_unchecked(recon.card, profile_id="document_reader"))
    grant = ic.build_policy([("document_reader", "general"), ("general", "general")])
    x, h = _direct_input((forged,), grant)
    assert x.policy_id == grant.policy_id
    assert _disclose(x, h, "r3_recon_notices", policy_id=grant.policy_id).rejection is (
        RejectionCode.PRODUCER_PRIVATE)
    y, yh = _direct_input((recon,), grant)                          # allow control
    assert _disclose(y, yh, "r3_recon_notices", policy_id=grant.policy_id).view is not None


def test_review_f7_appends_that_would_break_issue_are_refused_before_mutation():
    host = fx.FakeLineageHost()
    state = host.exclusion_state(RUN)
    good = fx.synthetic_record(1, 0)
    store = IntentContextStore(RUN, POLICY_1, True)
    executed_tomb = ic.tombstone(fx.synthetic_record(1, 0))
    with pytest.raises(LineageContractError, match="non-empty sealed worker"):
        store.append_sealed((executed_tomb,), state.epoch, sealed_workers=("",))
    bad_worker = ic.build_record(  # an unrepresentable worker: tombstoned at build
        root_run_id=RUN, round_index=1, entry_seq=0, attempt=1,
        task=fx._task("s1_0", "x", fx.SEARCH),
        summary=replace(fx.R3_SUMMARY, intent_id="s1_0", round_index=1, worker_run_id="bad id!"),
        artifact=fx.artifact_for(replace(fx.R3_SUMMARY, intent_id="s1_0", round_index=1,
                                         worker_run_id="bad id!")),
        vulnerabilities=(), assurance_policy_present=True)
    assert bad_worker.redacted
    with pytest.raises(LineageContractError):
        ic.append_projected(store, (bad_worker,), state)
    skipped = fx.synthetic_record(1, 1, skip=SkipKind.UNSTARTED)
    with pytest.raises(LineageContractError, match="worker"):
        store.append_sealed((skipped,), state.epoch, sealed_workers=("w-x",))
    private_skipped = fx.private_record(entry_seq=1, skip_kind=SkipKind.UNSTARTED,
                                        reason_code="budget", worker_run_id="w-doc")
    with pytest.raises(LineageContractError, match="no worker"):
        ic.append_projected(store, (good, private_skipped), state)    # whole batch refused
    assert len(store) == 0
    # Allow control: the store still issues, and a valid batch then issues the next round.
    store.issue_round_input(for_round=2, exclusion=state, accounts=None)
    assert ic.append_projected(store, (good, skipped), state) == 2
    issued = store.issue_round_input(for_round=2, exclusion=state, accounts=None)
    assert issued.membership.executed == (("s1_0", "w-1-0", 1),)
    assert issued.membership.skipped == (("s1_1", 1, SkipKind.UNSTARTED),)


def test_review_f8_totals_and_kind_caps_are_checked_before_rendering():
    with pytest.raises(LineageContractError, match="kept \\+ omitted"):
        _max_view(outcomes_omitted=9_999_999)
    _max_view(outcomes_omitted=9_999_999 - 16)                     # allow control
    pointer = ic.OwnedPointer("w-1", ReferenceKind.TRANSACTION, "tx")
    counts = {k: 0 for k in ReferenceKind}

    def with_pointers(n, omitted):
        return _max_view(
            pointers=tuple(replace(pointer, reference_id=f"tx{i}") for i in range(n)),
            pointers_omitted=tuple(PointerOmission(k, omitted if k is ReferenceKind.TRANSACTION
                                                   else counts[k]) for k in ReferenceKind))

    with pytest.raises(LineageContractError, match="kept \\+ omitted"):
        with_pointers(16, 9_999_984)
    with pytest.raises(LineageContractError, match="more than 16"):
        with_pointers(17, 0)
    view = with_pointers(16, 9_999_983)
    for budget in (2048, 900, 600):
        text = render_worker_view(view, max_bytes=budget)
        if text is RejectionCode.VIEW_TOO_LARGE:
            continue
        data = json.loads(text[1])
        assert data["outcomes_omitted"] + len(data["outcomes"]) == 9_999_999
        assert data["pointers_omitted"]["transaction"] + len(data["pointers"]) == 9_999_999
    record = fx.wide_scan_record()
    with pytest.raises(LineageContractError, match="kept \\+ omitted"):
        replace(record, outcomes_omitted=9_999_999)
    with pytest.raises(LineageContractError, match="kept \\+ omitted"):
        replace(record, card=replace(record.card, outcomes_omitted=9_999_999))


def test_review_f10_prior_intent_refs_never_alias_a_caller_list():
    refs = ["r3_recon_notices", 7, "bad id!"]
    task = fx._task("c1", "x", fx.SEARCH, prior_intent_refs=refs)
    refs.append("r5_params_notices")
    refs[0] = "changed"
    assert task.prior_intent_refs == ("r3_recon_notices", 7, "bad id!")
    assert type(task.prior_intent_refs) is tuple
    x, h, *_ = _round6()
    assert _refs(x, h, task.prior_intent_refs) == (
        (1, RejectionCode.MALFORMED), (2, RejectionCode.MALFORMED))    # positions kept
    plain = fx._task("c2", "x", fx.SEARCH, prior_intent_refs=("r3_recon_notices",))
    assert plain.prior_intent_refs == ("r3_recon_notices",)        # tuples are kept as given
    assert "prior_intent_refs" not in to_jsonable(fx._task("c3", "x", fx.SEARCH))


_LEGAL_ENDS = sorted(
    [item.value for item in StopReason][:8]
    + [ic.SKIPPED_PREFIX + code for code in ic.SKIP_REASON_CODES][:8]
    + [ic.PRIVATE_COMPLETED, ic.PRIVATE_FAILED, ic.REDACTED]
)


def _end_card(end, round_index=1):
    return {"round": round_index, "end": end, "outcomes": [], "vis": "shareable", "skip": ""}


def test_review_f11_repeated_rollups_conserve_end_counts():
    assert len(_LEGAL_ENDS) == len(set(_LEGAL_ENDS)) == 19
    assert all(ic._valid_end(end) for end in _LEGAL_ENDS)
    first = ref._rollup([_end_card(end) for end in _LEGAL_ENDS])
    # Hand-derived (section 6.2): 19 keys of count 1 -> 11 named by key order, 8 under other.
    assert first["end_counts"] == {**{end: 1 for end in _LEGAL_ENDS[:11]}, "other": 8}
    second = ref._rollup([first] + [_end_card(end, 2) for end in _LEGAL_ENDS])
    assert second["count"] == 38 and sum(second["end_counts"].values()) == 38
    # The 11 named keys now count 2; the other 8 tokens join the reserved bucket once.
    assert second["end_counts"] == {**{end: 2 for end in _LEGAL_ENDS[:11]}, "other": 16}
    third = ref._rollup([second, first])
    assert third["count"] == 57 and sum(third["end_counts"].values()) == 57
    assert len(third["end_counts"]) <= 12 and list(third["end_counts"])[-1] == "other"


def test_review_f12_named_seams_have_protocols_and_working_fakes():
    from base_harness.protocols import LineageOps, PayloadBuilder

    for fake, protocol in ((fx.FakePayloadBuilder(), PayloadBuilder),
                           (fx.FakeLineageOps(), LineageOps)):
        assert isinstance(fake, protocol)
        for name, member in inspect.getmembers(protocol, inspect.isfunction):
            if name.startswith("_"):
                continue
            assert list(inspect.signature(getattr(fake, name)).parameters) == list(
                inspect.signature(member).parameters)[1:], name
    # payload_builder reproduces the committed decide/finalize bytes from the legacy payload.
    builder = fx.FakePayloadBuilder()
    host = fx.FakeLineageHost(accounts=[(fx.ORIGIN, "alice", "lease_fresh")])
    x, h, *_ = _round6(host=host, read_accounts=True)
    legacy = json.loads(fx.load_legacy("legacy_decide_round6")["user"])
    frozen = json.dumps(legacy)
    out = builder.decide_payload(
        legacy, x, h, expected_run_id=RUN, round_index=6, expected_policy_id=POLICY_1_ID,
        open_required_work={"login_and_list": fx.SPEC.required_work["login_and_list"]})
    # Iteration 2 hoist (S3 3c): the recorded Wave 1 bytes with the guidance keys moved, as
    # test_intent_lineage_w2b._iter2_hoist does; still a byte-exact comparison.
    recorded = json.loads(fx.load_fixture("decide_normal")["expected_user"])
    hoisted: dict[str, object] = {}
    for key, value in recorded.items():
        if key == "intent_lineage_guidance":
            hoisted.update({k: recorded[k] for k in ref.HOISTED_GUIDANCE if k in recorded})
        if key not in ref.HOISTED_GUIDANCE:
            hoisted[key] = value
    assert list(recorded) != list(hoisted)                    # the fixture does hoist a key
    assert ref.dumps(out) == ref.dumps(hoisted)
    assert json.dumps(legacy) == frozen
    e, eh, *_ = fx.issue((), for_round=1)
    empty = builder.finalize_payload(
        json.loads(fx.load_legacy("legacy_finalize_empty")["user"]), e, eh, expected_run_id=RUN,
        round_index=1, expected_policy_id=POLICY_1_ID, open_required_work={})
    assert ref.dumps(empty) == fx.load_fixture("finalize_empty")["expected_user"]
    with pytest.raises(LineageFault) as caught:
        builder.decide_payload(legacy, x, h, expected_run_id=RUN, round_index=7,
                               expected_policy_id=POLICY_1_ID, open_required_work={})
    assert caught.value.fault is SnapshotFault.WRONG_ROUND


def _round6_journal():
    journal = fx.FakeJournal()
    journal.executed(3, fx.R3_RECON, fx.R3_SUMMARY, fx.artifact_for(fx.R3_SUMMARY, ("call_4",)))
    journal.executed(5, fx.R5_PARAMS_LINEAGE, fx.R5_SUMMARY,
                     fx.artifact_for(fx.R5_SUMMARY, ("call_17", "call_18")),
                     [fx.vulnerability("r5_params_notices", "w-9f0c", fx.R5_FINDING,
                                       fx.R5_ASSESSMENT)])
    journal.skipped(5, fx.R5_EXPORT, SkipKind.NOT_ADMITTED, "budget")
    return journal


def test_review_f12_lineage_ops_fake_seals_issues_and_admits():
    ops, journal = fx.FakeLineageOps(), _round6_journal()
    host = fx.FakeLineageHost(accounts=[(fx.ORIGIN, "alice", "lease_fresh")])
    store = IntentContextStore(RUN, POLICY_1, True)
    kwargs = dict(host=host, known_secrets=(), cancelled=False)
    assert ops.seal_round(store, journal, through_round=5, **kwargs) == 3
    assert ops.seal_round(store, journal, through_round=5, **kwargs) == 0
    x, h = ops.issue_round(store, journal, round_index=6, host=host, origins=(fx.ORIGIN,))
    seg = ref.segment(x, decide=True, required_work=fx.SPEC.required_work,
                      open_work=frozenset({"login_and_list"}))
    assert ref.dumps(seg) == fx.load_fixture("decide_normal")["segment"]
    decision = fx.PlannerDecision(
        round_index=6, action=fx.PlannerAction.CONTINUE, summary="s", intents=(
            fx._task("c1", "x", fx.SEARCH, prior_intent_refs=("r3_recon_notices",)),
            fx._task("c2", "x", fx.SEARCH, prior_intent_refs=("r5_export",)),
            fx._task("r3_recon_notices", "again", fx.SEARCH),
        ))
    working, admission = ops.receive_decision(
        decision, round_index=6, round_input=x, handoff=h,
        final_ids=frozenset({"r3_recon_notices", "r5_params_notices"}), journal=journal)
    assert [t.id for t in working.intents] == ["c1", "c2"]
    assert admission.receipts[2] == (2, "lineage:r6:i2", RejectionCode.ID_FINAL)
    admitted, rejections = ops.admit_round(working, admission, context_mode=LINEAGE,
                                           expected_run_id=RUN, round_index=6)
    assert [t.id for t in admitted.intents] == ["c1"]
    assert [(r.intent_id, r.codes) for r in rejections] == [
        ("c2", ((0, RejectionCode.NOT_EXECUTED),))]
    # The handoff's membership comes from the journal, not from the store it is checked against.
    store.append_sealed((fx.synthetic_record(5, 2),), x.exclusion.epoch)
    with pytest.raises(LineageFault) as caught:
        ops.issue_round(store, journal, round_index=6, host=host, origins=(fx.ORIGIN,))
    assert caught.value.fault is SnapshotFault.MEMBERSHIP


def _compaction_specs():
    """The 70 records of lineage_fakes.compaction_records, restated from its docstring rules:
    (round, seq, end, not_clean, skipped, fail, review). No reference code is used."""
    verdicts = ("FAIL", "REVIEW", "PASS")
    specs = []
    for round_index in range(1, 11):
        for seq in range(7):
            n = len(specs)
            rows = [verdicts[(n + j) % 3] for j in range(4)] if seq < 3 else []
            if seq == 6:
                end = "skipped:budget"
            elif seq == 3 and round_index >= 7:
                end = "max_steps"
            else:
                end = "completed"
            specs.append((round_index, seq, end, end == "max_steps", seq == 6,
                          rows.count("FAIL"), rows.count("REVIEW")))
    return specs


def _hand_rollup(specs):
    ends = {}
    for spec in specs:
        ends[spec[2]] = ends.get(spec[2], 0) + 1
    return {
        "rounds": [min(s[0] for s in specs), max(s[0] for s in specs)], "count": len(specs),
        "end_counts": dict(sorted(ends.items(), key=lambda kv: (-kv[1], kv[0]))),
        "fail": sum(s[5] for s in specs), "review": sum(s[6] for s in specs),
        "not_clean": sum(s[3] for s in specs), "skipped": sum(s[4] for s in specs),
        "redacted": 0,
    }


def test_review_f12_compaction_step_fixtures_match_a_hand_derivation():
    specs = _compaction_specs()
    assert len(specs) == 70

    def seg(name):
        return json.loads(fx.load_fixture(name)["segment"])

    def split(s):
        ledger = s["intent_ledger"]
        return ([r for r in ledger if r.get("rollup")], [r for r in ledger if not r.get("rollup")])

    # Step 1: detail outside the latest round (10) is cut to 768 characters; round 10 untouched.
    for item in seg("decide_compacted_step1")["active_intent_contexts"]:
        assert len(item["detail_text"]) == (len(fx.LONG) if item["round"] == 10 else 768)
    # Step 5: no overlay record of rank 4 (O1 older) or 5 (O2 only) is left.
    for item in seg("decide_compacted_step5")["active_intent_contexts"]:
        assert "o3" in item["active_by"] or item["round"] == 10
    # Step 6: matrix re-folded to (40, 20), blockers to 10; totals are never rewritten.
    facts = seg("decide_compacted_step6")["pinned_facts"]
    fails = sum(s[5] for s in specs)
    plain = [r for r in facts["test_matrix"] if not r.get("fold")]
    folds = [r for r in facts["test_matrix"] if r.get("fold")]
    assert fails == 40 and len(plain) == 40 and {r["verdict"] for r in plain} == {"FAIL"}
    expected_folds = {}
    for s in specs:
        if s[1] < 3:    # seq 0, 1, 2 -> profiles general, sqli_exposure, sqli_proof (n % 7)
            profile = ("general", "sqli_exposure", "sqli_proof")[s[1]]
            for verdict, count in (("REVIEW", s[6]), ("PASS", 4 - s[5] - s[6])):
                key = (verdict, profile)
                expected_folds[key] = expected_folds.get(key, 0) + count
    assert {(r["verdict"], r["profile"]): r["count"] for r in folds} == expected_folds
    assert (facts["test_matrix_total"], facts["test_matrix_omitted_count"]) == (120, 0)
    assert (len(facts["blockers"]), facts["blockers_omitted_count"], facts["blockers_total"]) == (
        10, 10, 20)
    # Step 8: one aligned chunk of the 32 oldest cards; the newest 38 stay as cards.
    rollups, cards = split(seg("decide_compacted_step8"))
    assert [{k: v for k, v in r.items() if k != "rollup"} for r in rollups] == [
        _hand_rollup(specs[:32])]
    assert len(cards) == 38 and (cards[0]["round"], cards[0]["id"]) == (5, "s5_4")
    # Step 9 (and finalize): one rollup of everything but the newest 12 cards.
    for name in ("decide_compacted_step9", "finalize_compacted", "decide_compacted_twice"):
        rollups, cards = split(seg(name))
        assert [{k: v for k, v in r.items() if k != "rollup"} for r in rollups] == [
            _hand_rollup(specs[:58])], name
        assert [c["id"] for c in cards] == [f"s{s[0]}_{s[1]}" for s in specs[58:]]
        overlay = seg(name)["active_intent_contexts"]
        assert len(overlay) <= 6 and all(len(i["detail_text"]) <= 400 for i in overlay)
    # Every rollup in every committed fixture conserves its count (finding 11).
    for name in ("decide_compacted_step8", "decide_compacted_step9", "decide_compacted_twice",
                 "finalize_compacted"):
        for rollup in split(seg(name))[0]:
            assert sum(rollup["end_counts"].values()) == rollup["count"]


# ----------------------------------------------------------------- Wave 1 review, round 2


def test_review_r2_f2_nested_result_must_name_the_artifact_worker():
    # Outer artifact and both summaries name w-9f0c; the RunResult whose status authorizes
    # sharing names w-77aa. app.py passes worker_run_id as RunResult.run_id, so this is foreign.
    own = fx.artifact_for(fx.R5_SUMMARY, ("call_17",))
    assert (own.worker_run_id, own.summary.worker_run_id, own.result.run_id) == (
        "w-9f0c", "w-9f0c", "w-9f0c")
    foreign = replace(own, result=replace(own.result, run_id="w-77aa"))
    assert ic.artifact_clean(foreign)                  # the clean rule alone would share it
    with pytest.raises(LineageContractError, match="another worker"):
        ic.build_record(**_r5_kwargs(summary=fx.R5_SUMMARY, artifact=foreign))
    with pytest.raises(LineageContractError, match="another worker"):
        build_entry_record(**_r5_kwargs(skip_kind=SkipKind.NONE, reason_code="",
                                        summary=fx.R5_SUMMARY, artifact=foreign))
    private_task = replace(fx.R5_PARAMS_LINEAGE, inputs=("doc1",))
    with pytest.raises(LineageContractError):
        build_entry_record(**_r5_kwargs(task=private_task, skip_kind=SkipKind.NONE,
                                        reason_code="", summary=fx.R5_SUMMARY, artifact=foreign))
    # Allow control: the same attempt with its own nested result is shared and disclosed.
    record = ic.build_record(**_r5_kwargs(summary=fx.R5_SUMMARY, artifact=own))
    assert record.visibility is Visibility.SHAREABLE
    x, h, *_ = fx.issue((fx.round6_records()[0], record), for_round=6)
    assert _disclose(x, h, "r5_params_notices").view is not None


def _epoch_state(context_ids=0, secrets=0, complete=True):
    ids = frozenset(f"ctx-{n}" for n in range(context_ids))
    return ExclusionState(RUN, ExclusionEpoch(context_ids, secrets, complete), ids,
                          lambda text: False)


def _stale(call):
    with pytest.raises(LineageFault) as caught:
        call()
    assert caught.value.fault is SnapshotFault.EXCLUSION


def test_review_r2_f3_empty_store_keeps_its_exclusion_history():
    host = fx.FakeLineageHost(accounts=[(fx.ORIGIN, "alice", "lease_fresh"),
                                        (fx.ORIGIN, "bob", "lease_fresh")])
    host.register("alice")
    newer = host.exclusion_state(RUN)
    assert newer.epoch == ExclusionEpoch(1, 0, True)
    store = IntentContextStore(RUN, POLICY_1, True)
    issued = store.issue_round_input(
        for_round=8, exclusion=newer,
        accounts=collect_account_states(host, RUN, 8, (fx.ORIGIN,), newer))
    assert [row.account for row in issued.accounts.rows] == ["bob"]
    # The same round and the very same account rows under the earlier (0,0,true) state: the
    # store holds no record, but it already met (1,0,true), so the alias cannot come back.
    older = fx.FakeLineageHost(accounts=[(fx.ORIGIN, "alice", "lease_fresh"),
                                         (fx.ORIGIN, "bob", "lease_fresh")])
    stale = older.exclusion_state(RUN)
    assert stale.epoch == ExclusionEpoch(0, 0, True)
    _stale(lambda: store.issue_round_input(
        for_round=8, exclusion=stale,
        accounts=collect_account_states(older, RUN, 8, (fx.ORIGIN,), stale)))
    assert len(store) == 0
    # Stale appends after the newer issue are refused before mutation, through both APIs.
    _stale(lambda: ic.append_projected(store, (fx.synthetic_record(1, 0),), stale))
    _stale(lambda: store.append_sealed((fx.synthetic_record(1, 0),), stale.epoch))
    assert len(store) == 0
    # Controls: an equivalent fresh read reissues; the store still accepts the current epoch.
    again = store.issue_round_input(
        for_round=8, exclusion=host.exclusion_state(RUN),
        accounts=collect_account_states(host, RUN, 8, (fx.ORIGIN,), newer))
    assert again.snapshot.snapshot_id == issued.snapshot.snapshot_id
    assert [row.account for row in again.accounts.rows] == ["bob"]
    assert ic.append_projected(store, (fx.synthetic_record(1, 0),), newer) == 1


def test_review_r2_f3_populated_store_refuses_incomparable_and_stale_epochs():
    store = IntentContextStore(RUN, POLICY_1, True)
    first = _epoch_state(1, 0)
    assert ic.append_projected(store, (fx.synthetic_record(1, 0),), first) == 1
    store.issue_round_input(for_round=2, exclusion=first, accounts=None)
    # (1,0,true) -> (0,1,true) is not an advance: the context-ID count decreased.
    swapped = _epoch_state(0, 1)
    assert not swapped.epoch.advanced_from(first.epoch)
    assert not first.epoch.advanced_from(swapped.epoch)
    _stale(lambda: store.issue_round_input(for_round=2, exclusion=swapped, accounts=None))
    _stale(lambda: ic.append_projected(store, (fx.synthetic_record(2, 0),), swapped))
    _stale(lambda: store.append_sealed((fx.synthetic_record(2, 0),), swapped.epoch))
    assert len(store) == 1
    # Normal advance on both components; then the previous epoch is stale for every API.
    advanced = _epoch_state(2, 1)
    issued = store.issue_round_input(for_round=2, exclusion=advanced, accounts=None)
    assert issued.snapshot.exclusion_epoch == ExclusionEpoch(2, 1, True)
    for old in (first, swapped):
        _stale(lambda old=old: store.issue_round_input(for_round=2, exclusion=old,
                                                       accounts=None))
        _stale(lambda old=old: ic.append_projected(store, (fx.synthetic_record(2, 0),), old))
        _stale(lambda old=old: store.append_sealed((fx.synthetic_record(2, 0),), old.epoch))
    assert len(store) == 1
    # Equal-epoch appends and an equivalent reissue are accepted; an index that turns
    # incomplete is an advance and cannot be undone.
    assert store.append_sealed((fx.synthetic_record(2, 0),), advanced.epoch) == 1
    reissued = store.issue_round_input(for_round=3, exclusion=_epoch_state(2, 1),
                                       accounts=None)
    assert len(reissued.snapshot.records) == 2
    store.issue_round_input(for_round=3, exclusion=_epoch_state(2, 1, complete=False),
                            accounts=None)
    _stale(lambda: store.issue_round_input(for_round=3, exclusion=_epoch_state(2, 1),
                                           accounts=None))
    assert ic.append_projected(store, (fx.synthetic_record(3, 0),),
                               _epoch_state(3, 1, complete=False)) == 1


def test_review_r3_f3_rejects_completeness_rollback_with_count_increase():
    def _stale(fn):
        with pytest.raises(LineageFault) as exc:
            fn()
        assert exc.value.fault is SnapshotFault.EXCLUSION

    incomplete = ExclusionState(
        RUN, ExclusionEpoch(1, 0, False), frozenset({"ctx-0"}), lambda _text: None,
    )
    mixed_rollback = ExclusionState(
        RUN, ExclusionEpoch(2, 0, True), frozenset({"ctx-0", "ctx-1"}), lambda _text: False,
    )
    assert not mixed_rollback.epoch.advanced_from(incomplete.epoch)
    assert not incomplete.epoch.advanced_from(mixed_rollback.epoch)

    accounts = AccountStates(
        RUN, 8, (ic.AccountStateRow(fx.ORIGIN, "alice", "lease_fresh"),), 1, 0,
    )
    s_issue = IntentContextStore(RUN, POLICY_1, True)
    issued = s_issue.issue_round_input(for_round=8, exclusion=incomplete, accounts=accounts)
    assert issued.accounts is not None and issued.accounts.rows == ()
    _stale(lambda: s_issue.issue_round_input(for_round=8, exclusion=mixed_rollback,
                                             accounts=accounts))
    assert len(s_issue) == 0

    s_sealed = IntentContextStore(RUN, POLICY_1, True)
    s_sealed.issue_round_input(for_round=8, exclusion=incomplete, accounts=accounts)
    _stale(lambda: s_sealed.append_sealed((), mixed_rollback.epoch))
    assert len(s_sealed) == 0

    s_proj = IntentContextStore(RUN, POLICY_1, True)
    s_proj.issue_round_input(for_round=8, exclusion=incomplete, accounts=accounts)
    _stale(lambda: ic.append_projected(s_proj, (), mixed_rollback))
    assert len(s_proj) == 0


def test_review_r2_f12_g1_rejection_reports_the_received_decision_index():
    ops, journal = fx.FakeLineageOps(), _round6_journal()
    host = fx.FakeLineageHost()
    store = IntentContextStore(RUN, POLICY_1, True)
    ops.seal_round(store, journal, through_round=5, host=host, known_secrets=(),
                   cancelled=False)
    x, h = ops.issue_round(store, journal, round_index=6, host=host, origins=(fx.ORIGIN,))
    decision = fx.PlannerDecision(
        round_index=6, action=fx.PlannerAction.CONTINUE, summary="s", intents=(
            fx._task("r3_recon_notices", "again", fx.SEARCH),                  # G0, index 0
            fx._task("c1", "x", fx.SEARCH, prior_intent_refs=("no_such_intent",)),  # G1, 1
            fx._task("c2", "x", fx.SEARCH, prior_intent_refs=("r3_recon_notices",)),
        ))
    working, admission = ops.receive_decision(
        decision, round_index=6, round_input=x, handoff=h,
        final_ids=frozenset({"r3_recon_notices", "r5_params_notices"}), journal=journal)
    assert admission.receipts[0] == (0, "lineage:r6:i0", RejectionCode.ID_FINAL)
    assert [t.id for t in working.intents] == ["c1", "c2"]
    admitted, rejections = ops.admit_round(working, admission, context_mode=LINEAGE,
                                           expected_run_id=RUN, round_index=6)
    assert [t.id for t in admitted.intents] == ["c2"]
    assert [(r.intent_index, r.intent_id, r.stage) for r in rejections] == [(1, "c1", "g1")]
    assert decision.intents[rejections[0].intent_index].id == "c1"


def _expected_compaction_chain():
    """Expected step segments derived only from the committed uncompacted input with plain
    JSON and the RFC section 9.2 rules for this fixture. No writer, ladder or reference code."""
    import copy

    start = json.loads(fx.load_fixture("decide_compaction_input")["segment"])
    latest = max(item["round"] for item in start["active_intent_contexts"])

    def trim(segment, limit, rounds):
        for item in segment["active_intent_contexts"]:
            if item["round"] in rounds:
                raw = item["detail_text"].encode("utf-8")
                if len(raw) > limit:
                    whole = len(raw) + item["detail_omitted_bytes"]
                    item["detail_text"] = raw[:limit].decode("utf-8", errors="ignore")
                    item["detail_omitted_bytes"] = whole - len(
                        item["detail_text"].encode("utf-8"))
                    segment["active_intent_contexts_omitted"]["detail_trimmed"] += 1

    def rollup(cards):
        ends = {}
        for card in cards:
            ends[card["end"]] = ends.get(card["end"], 0) + 1
        verdicts = [row[1] for card in cards for row in card["outcomes"]]
        return {
            "rollup": True,
            "rounds": [min(c["round"] for c in cards), max(c["round"] for c in cards)],
            "count": len(cards),
            "end_counts": dict(sorted(ends.items(), key=lambda kv: (-kv[1], kv[0]))),
            "fail": verdicts.count("FAIL"), "review": verdicts.count("REVIEW"),
            "not_clean": sum(1 for c in cards if not c["clean"] and not c["skip"]),
            "skipped": sum(1 for c in cards if c["skip"]),
            "redacted": sum(1 for c in cards if c.get("redacted")),
        }

    steps = {}
    # Step 1: detail outside the latest round cut to 768 bytes.
    seg = copy.deepcopy(start)
    trim(seg, 768, {r for r in range(latest)})
    steps["decide_compacted_step1"] = copy.deepcopy(seg)
    # Step 5: drop O1-only overlay records outside the latest round (counted as o1_older).
    keep = [i for i in seg["active_intent_contexts"]
            if "o3" in i["active_by"] or i["round"] == latest]
    seg["active_intent_contexts_omitted"]["o1_older"] += (
        len(seg["active_intent_contexts"]) - len(keep))
    seg["active_intent_contexts"] = keep
    steps["decide_compacted_step5"] = copy.deepcopy(seg)
    # Step 6: FAIL rows kept in order, other verdicts folded per (verdict, profile); blockers
    # cut to 10 with the cut counted; totals untouched.
    facts = seg["pinned_facts"]
    rows = facts["test_matrix"]
    folds = []
    for verdict in ("REVIEW", "PASS"):
        for profile in sorted({r["profile"] for r in rows if r["verdict"] == verdict}):
            folds.append({"fold": True, "verdict": verdict, "profile": profile, "count": sum(
                1 for r in rows if (r["verdict"], r["profile"]) == (verdict, profile))})
    facts["test_matrix"] = [r for r in rows if r["verdict"] == "FAIL"] + folds
    facts["blockers_omitted_count"] += len(facts["blockers"]) - 10
    facts["blockers"] = facts["blockers"][:10]
    steps["decide_compacted_step6"] = copy.deepcopy(seg)
    # Step 8: the 32 oldest cards fold into one rollup.
    cards = seg["intent_ledger"]
    seg["intent_ledger"] = [rollup(cards[:32])] + cards[32:]
    steps["decide_compacted_step8"] = copy.deepcopy(seg)
    # Step 9: everything but the newest 12 cards in one rollup; overlay capped at 6 by
    # dropping the oldest O1-only latest-round records; every detail cut to 400 bytes.
    seg["intent_ledger"] = [rollup(cards[:58])] + cards[58:]
    overlay = seg["active_intent_contexts"]
    while len(overlay) > 6:
        drop = next(i for i in overlay if i["active_by"] == ["o1"] and i["round"] == latest)
        overlay.remove(drop)
        seg["active_intent_contexts_omitted"]["o1_latest"] += 1
    trim(seg, 400, {i["round"] for i in overlay})
    steps["decide_compacted_step9"] = copy.deepcopy(seg)
    steps["decide_compacted_twice"] = copy.deepcopy(seg)       # a fixed point
    # Finalize carries no account facts; everything else equals the compacted decide segment.
    final = copy.deepcopy(seg)
    for key in ("accounts_available", "accounts", "accounts_total", "accounts_omitted_count"):
        del final["pinned_facts"][key]
    steps["finalize_compacted"] = final
    return steps


def test_review_r2_f12_compaction_fixtures_equal_independent_bytes():
    expected = _expected_compaction_chain()
    for name, segment in expected.items():
        committed = fx.load_fixture(name)["segment"]
        assert json.dumps(segment) == committed, name
        assert hashlib.sha256(committed.encode("utf-8")).hexdigest() == (
            fx.load_fixture(name)["segment_sha256"]), name
    # Mutation control: a same-length change to one retained detail is caught by bytes.
    step1 = expected["decide_compacted_step1"]
    text = step1["active_intent_contexts"][0]["detail_text"]
    step1["active_intent_contexts"][0]["detail_text"] = "X" * len(text)
    assert json.dumps(step1) != fx.load_fixture("decide_compacted_step1")["segment"]
    assert len(json.dumps(step1)) == len(fx.load_fixture("decide_compacted_step1")["segment"])
