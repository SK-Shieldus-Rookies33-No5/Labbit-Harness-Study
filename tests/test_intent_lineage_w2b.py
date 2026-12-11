"""Wave 2 slice B contract tests: the intent-lineage planner payload and prompts (RFC v6 section
6 and section 10, rows B-1 to B-7).

Expected values come from the committed Wave 1 wire fixtures (`tests/fixtures/intent_lineage/wire`,
pinned by SHA-256 in `wire_lines.json`), from the literal texts of RFC v6 sections 6.4 and 6.6,
or from member sets written out by hand in each test. No test here derives its expectation from
the reference serializer (`lineage_wire_reference`) or from the builder under test.

Not covered here (Wave 3): the builder wired through slice A's `payload_builder` seam in
`Planner.decide`, and slice A's own call sites for the prompt names and card override. B-7 composes
the lineage system prompt through the real `build_decision_messages` with those two call sites
simulated by monkeypatching the two names it already imports.
"""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import lineage_fakes as fx
import pytest

from base_harness import protocols
from base_harness.config import LoopLimits
from base_harness.context_compaction import _json_text
from base_harness.intent_context import (
    MAX_OVERLAY_BYTES,
    POLICY_1,
    SHARING_PROFILES,
    LineageContractError,
    LineageFault,
    SkipKind,
    SnapshotFault,
    build_record,
    build_skipped_record,
)
from base_harness.planner import iterative
from base_harness.planner import lineage_payload as lp
from base_harness.planner.lineage_payload import (
    LINEAGE_SEGMENT_KEYS,
    LineagePayloadBuilder,
    apply_profile_card_overrides,
    decision_retry_id_sentence,
    lineage_profile_card_overrides,
    lineage_prompt_names,
)
from base_harness.prompts import load_prompt, prompts_root
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_LEGACY,
    Finding,
    IntentExecutionSummary,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
)

ROOT = Path(__file__).resolve().parents[1]
GUIDANCE = "@intent_lineage_guidance"
RUN = fx.RUN_ID
ORIGIN = fx.ORIGIN
BUILDER = LineagePayloadBuilder(GUIDANCE)
DROP_KEYS = ("o4", "o3", "o1_latest", "o1_older", "o2")
# RFC v6 section 6.4, the fixed retry texts (the contract, not the module constant).
RETRY = {
    "policy_blocked": "different tool or in-scope target",
    "permission_denied": "narrower request only",
    "waf": "none in this run for the same subject and check",
    "baseline_unreachable": "a new baseline under a current context",
    "tool_unavailable": "a different profile, or valid inputs",
}
# RFC v6 section 6.6, verbatim.
ORACLE_PREREQUISITES = (
    "A recorded normal HTTP call containing the parameter (baseline_call_id), the parameter "
    "name and location, an oracle kind enabled for this run, and, when the call needed a "
    "session, the account alias listed in pinned_facts.accounts. The worker obtains the "
    "session with auth_context_handoff; do not write an auth context ID."
)


# =========================================================================== helpers


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def segment_of(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: payload[key] for key in LINEAGE_SEGMENT_KEYS}


def build(
    records, for_round: int, *, decide: bool = True, assurance: bool = True,
    host: fx.FakeLineageHost | None = None, read_accounts: bool = False, accounts=None,
    policy=POLICY_1, open_work: dict[str, tuple[str, ...]] | None = None,
    legacy: dict[str, Any] | None = None, builder: LineagePayloadBuilder = BUILDER,
) -> dict[str, Any]:
    round_input, handoff, *_ = fx.issue(
        records, for_round=for_round, assurance=assurance, host=host,
        read_accounts=read_accounts, accounts=accounts, policy=policy,
    )
    method = builder.decide_payload if decide else builder.finalize_payload
    return method(
        legacy if legacy is not None else {"prior_summaries": []}, round_input, handoff,
        expected_run_id=RUN, round_index=for_round, expected_policy_id=policy.policy_id,
        open_required_work=open_work or {},
    )


def seg(records, for_round: int, **kwargs: Any) -> dict[str, Any]:
    return segment_of(build(records, for_round, **kwargs))


def overlay_ids(segment: dict[str, Any]) -> dict[str, list[str]]:
    return {item["id"]: item["active_by"] for item in segment["active_intent_contexts"]}


def check_identities(segment: dict[str, Any]) -> None:
    """The kept + folded + omitted = total identities of section 6.2."""
    ledger = segment["intent_ledger"]
    assert len(ledger) == segment["intent_ledger_total"]
    omitted = segment["active_intent_contexts_omitted"]
    assert list(omitted) == [*DROP_KEYS, "detail_trimmed"]
    assert len(segment["active_intent_contexts"]) + sum(omitted[k] for k in DROP_KEYS) == (
        segment["active_intent_contexts_total"])
    unresolved = segment["lineage_unresolved"]
    assert len(unresolved["open_required_work"]) + unresolved["open_required_work_omitted"] == (
        unresolved["open_required_work_total"])
    facts = segment["pinned_facts"]
    if "accounts" in facts:
        assert len(facts["accounts"]) + facts["accounts_omitted_count"] == facts["accounts_total"]
    matrix = facts["test_matrix"]
    assert len(matrix) <= 150
    plain = sum(1 for row in matrix if not row.get("fold"))
    folded = sum(row["count"] for row in matrix if row.get("fold"))
    assert plain + folded + facts["test_matrix_omitted_count"] == facts["test_matrix_total"]
    assert len(facts["blockers"]) + facts["blockers_omitted_count"] == facts["blockers_total"]
    assert len(facts["blockers"]) <= 40


def record(
    round_index: int, entry_seq: int, *, profile: str = "general",
    outcomes=(), activities=(), stop: StopReason = StopReason.COMPLETED, refs=(),
    subject_path: str | None = None, detail: str = "done", assurance: bool = True,
    tool_errors: int = 0, intent_id: str | None = None,
):
    """An executed record like `fx.synthetic_record`, with any tool statuses and either
    assurance value. `outcomes`: (check, verdict, reason_code); `activities`: (tool, status)."""
    identifier = intent_id or f"s{round_index}_{entry_seq}"
    worker = f"w-{round_index}-{entry_seq}"
    target = ORIGIN + (subject_path or f"/api/r{round_index}/e{entry_seq}")
    task = fx._task(identifier, f"work {identifier}", target, profile_id=profile,
                    prior_intent_refs=tuple(refs))
    findings = tuple(
        Finding(check=check, verdict=verdict, title="t", target=target, rationale="r",
                reason_code=reason)
        for check, verdict, reason in outcomes
    )
    summary = IntentExecutionSummary(
        intent_id=identifier, worker_run_id=worker, round_index=round_index,
        intent=f"work {identifier}", target=target, stop_reason=stop, final_text=detail,
        steps=1, tool_calls=1,
        tool_activities=(ToolActivitySummary("ok0", "http_request", ToolStatus.OK, target),)
        + tuple(
            ToolActivitySummary(f"a{n}", name, status, target)
            for n, (name, status) in enumerate(activities)
        ),
        findings=findings, tool_error_count=tool_errors,
    )
    vulns = [
        fx.vulnerability(identifier, worker, finding, fx.assessed(worker, n), number=n)
        for n, finding in enumerate(findings)
    ]
    return build_record(
        root_run_id=RUN, round_index=round_index, entry_seq=entry_seq, attempt=1, task=task,
        summary=summary, artifact=fx.artifact_for(summary, (f"t{round_index}_{entry_seq}",)),
        vulnerabilities=vulns, assurance_policy_present=assurance,
    )


def skipped(round_index: int, entry_seq: int, reason: str, *, assurance: bool = True,
            subject_path: str | None = None, intent_id: str | None = None):
    identifier = intent_id or f"s{round_index}_{entry_seq}"
    target = ORIGIN + (subject_path or f"/api/r{round_index}/e{entry_seq}")
    return build_skipped_record(
        root_run_id=RUN, round_index=round_index, entry_seq=entry_seq, attempt=1,
        task=fx._task(identifier, f"work {identifier}", target),
        skip_kind=SkipKind.NOT_ADMITTED, reason_code=reason, assurance_policy_present=assurance,
    )


# =========================================================================== B-2 wire


SPLICED = {
    # fixture: (records, round, decide, assurance, host accounts / reader, open work, policy)
    "decide_empty": lambda: dict(records=(), for_round=1, accounts=fx.empty_accounts(1)),
    "finalize_empty": lambda: dict(records=(), for_round=1, decide=False),
    "decide_no_policy": lambda: dict(records=fx.round2_records(assurance=False), for_round=2,
                                     assurance=False),
    "decide_normal": lambda: dict(
        records=fx.round6_records(), for_round=6, read_accounts=True,
        host=fx.FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")]),
        open_work={"login_and_list": ("r6_login", "r6_list")}),
    "decide_empty_no_policy": lambda: dict(records=(), for_round=1, assurance=False,
                                           accounts=fx.empty_accounts(1)),
    "finalize_empty_no_policy": lambda: dict(records=(), for_round=1, decide=False,
                                             assurance=False),
    "decide_partial_grant": lambda: dict(
        records=fx.round6_records(), for_round=6, read_accounts=True,
        host=fx.FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")]),
        policy=fx.build_policy([("general", "general")], outcome=False,
                               pointer_kinds=(fx.ReferenceKind.TRANSACTION,)),
        open_work={"login_and_list": ("r6_login", "r6_list")}),
    "decide_accounts_unavailable": lambda: dict(
        records=fx.round6_records(), for_round=6, read_accounts=True,
        host=fx.FakeLineageHost(accounts=None),
        open_work={"login_and_list": ("r6_login", "r6_list")}),
}
SEGMENT_ONLY = {
    "decide_over_caps": lambda: dict(
        records=fx.over_caps_records(), for_round=fx.OVER_CAPS_ROUND, read_accounts=True,
        host=fx.FakeLineageHost(accounts=fx.over_caps_accounts()),
        open_work=dict(fx.OVER_CAPS_WORK)),
    "decide_compaction_input": lambda: dict(
        records=fx.compaction_records(), for_round=fx.COMPACTION_ROUND, read_accounts=True,
        host=fx.FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")])),
}
W_LINES = {"decide_empty": "W-1", "finalize_empty": "W-2", "decide_no_policy": "W-3",
           "decide_normal": "W-4", "decide_empty_no_policy": "W-9",
           "finalize_empty_no_policy": "W-10"}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# Iteration 2 amendment of section 6.1 (mythos design section 5 row 2), written out by hand: these
# legacy keys, when present, move in this order to immediately before the nine-key segment.
ITER2_HOISTED = ("bola_guidance", "xss_guidance", "sqli_guidance", "file_download_guidance",
                 "oracle_guidance", "login_guidance")


def _iter2_hoist(expected_user: str) -> str:
    """The recorded Wave 1 `expected_user` (pre-Iteration-2 key order) with the hoist applied."""
    recorded = json.loads(expected_user)
    out: dict[str, Any] = {}
    for key, value in recorded.items():
        if key == "intent_lineage_guidance":
            out.update({k: recorded[k] for k in ITER2_HOISTED if k in recorded})
        if key not in ITER2_HOISTED:
            out[key] = value
    return dumps(out)


@pytest.mark.parametrize("name", sorted(SPLICED))
def test_b2_spliced_user_message_equals_the_fixture_byte_for_byte(name):
    fixture = fx.load_fixture(name)
    case = SPLICED[name]()
    legacy = json.loads(fx.load_legacy(fixture["legacy"])["user"])
    before = copy.deepcopy(legacy)
    payload = build(case.pop("records"), case.pop("for_round"), legacy=legacy, **case)
    assert legacy == before                                       # never mutated
    # Iteration 2: the recorded bytes with the guidance hoist applied (was: == expected_user).
    assert dumps(payload) == _iter2_hoist(fixture["expected_user"])
    line = dumps(segment_of(payload))
    assert line == fixture["segment"]
    assert _sha(line) == fixture["segment_sha256"]
    if name in W_LINES:                                           # the literal lines of 6.7
        literal = fx.load_wire_lines()[W_LINES[name]]
        assert line == literal["line"] and _sha(line) == literal["sha256"]
    # Removed keys are gone; every legacy key keeps value and relative order.
    for gone in ("prior_summaries", "executed_intent_ids", "prior_summaries_guidance"):
        assert gone not in payload
    kept = [k for k in legacy if k not in ("prior_summaries", "executed_intent_ids",
                                            "prior_summaries_guidance")]
    # Iteration 2: the present ITER2_HOISTED keys leave their legacy position and sit, in that
    # order, right before the segment; every other kept key keeps its relative order.
    hoisted = [k for k in ITER2_HOISTED if k in legacy]
    at = list(legacy).index("prior_summaries")
    head = [k for k in kept[:at] if k not in hoisted]
    tail = [k for k in kept[at:] if k not in hoisted]
    assert [k for k in payload if k not in LINEAGE_SEGMENT_KEYS] == head + hoisted + tail
    for key in kept:
        assert payload[key] == legacy[key], key
    if "findings" in legacy:
        assert payload["findings"] == legacy["findings"]
        assert payload["incomplete_work"] == legacy["incomplete_work"]
    # The segment sits exactly where prior_summaries was, after the hoisted guidance.
    keys = list(payload)
    assert keys[at: at + len(hoisted)] == hoisted
    assert keys[at + len(hoisted): at + len(hoisted) + 9] == list(LINEAGE_SEGMENT_KEYS)


# Mythos Iteration 3 design, S3 3c: the fake payload builder used by every slice A / planner
# integration test must emit the key order production emits. The six-guidance tail is written
# in the reverse of the hoist order, so a fake that kept the legacy tail order (or hoisted in the
# wrong order) fails even where the recorded legacy payload holds one guidance key.
_ALL_GUIDANCE_TAIL = {key: f"{key} static text" for key in reversed(ITER2_HOISTED)}


@pytest.mark.parametrize("guidance", ["recorded", "all_six"])
@pytest.mark.parametrize("name", sorted(n for n in SPLICED if n.startswith("decide_")))
def test_fake_payload_builder_key_order_matches_production(name, guidance):
    fixture = fx.load_fixture(name)
    legacy = json.loads(fx.load_legacy(fixture["legacy"])["user"])
    if guidance == "all_six":
        legacy = {k: v for k, v in legacy.items() if k not in ITER2_HOISTED}
        legacy.update(_ALL_GUIDANCE_TAIL)
    fake = fx.FakePayloadBuilder()
    produced = build(legacy=copy.deepcopy(legacy), **SPLICED[name]())
    faked = build(legacy=copy.deepcopy(legacy), builder=fake, **SPLICED[name]())
    assert fake.calls == [("decide", SPLICED[name]()["for_round"])]
    assert tuple(faked) == tuple(produced)
    present = [k for k in ITER2_HOISTED if k in legacy]
    at = list(produced).index("intent_lineage_guidance")
    assert list(produced)[at - len(present): at] == present
    if guidance == "all_six":
        assert present == list(ITER2_HOISTED)


@pytest.mark.parametrize("name", sorted(SEGMENT_ONLY))
def test_b2_segment_only_fixtures_byte_for_byte(name):
    fixture = fx.load_fixture(name)
    case = SEGMENT_ONLY[name]()
    line = dumps(seg(case.pop("records"), case.pop("for_round"), **case))
    assert line == fixture["segment"] and _sha(line) == fixture["segment_sha256"]
    check_identities(json.loads(line))


def test_b2_tombstone_card_and_fold_row_equal_w8():
    host = fx.FakeLineageHost()
    host.register("w-4-0")
    tomb = seg((fx.tombstone_example_record(),), 5, host=host)["intent_ledger"][0]
    fold = seg(fx.fold_example_records(), 6)["pinned_facts"]["test_matrix"][-1]
    line = dumps([tomb, fold])
    literal = fx.load_wire_lines()["W-8"]
    assert line == literal["line"] == fx.load_fixture("tombstone_and_fold")["segment"]
    assert _sha(line) == literal["sha256"]


def test_b2_builder_is_the_protocol_and_reads_the_guidance_file_by_default():
    assert isinstance(BUILDER, protocols.PayloadBuilder)
    default = LineagePayloadBuilder()
    payload = build((), 1, builder=default, accounts=fx.empty_accounts(1))
    text = (prompts_root() / "planner" / "intent_lineage_guidance.md").read_text("utf-8")
    assert payload["intent_lineage_guidance"] == text.removesuffix("\n")
    assert payload["intent_lineage_guidance"] == load_prompt(lp.INTENT_LINEAGE_GUIDANCE_PROMPT)
    with pytest.raises(ValueError):
        LineagePayloadBuilder("")


@pytest.mark.parametrize(("field", "value", "fault"), [
    ("expected_run_id", "run-other", SnapshotFault.FOREIGN_RUN),
    ("round_index", 7, SnapshotFault.WRONG_ROUND),
    ("expected_policy_id", "0" * 64, SnapshotFault.POLICY),
])
def test_b2_the_pair_is_verified_first_and_a_fault_builds_nothing(field, value, fault):
    round_input, handoff, *_ = fx.issue(fx.round6_records(), for_round=6)
    kwargs = dict(expected_run_id=RUN, round_index=6, expected_policy_id=POLICY_1.policy_id,
                  open_required_work={})
    legacy = {"prior_summaries": []}
    for method in (BUILDER.decide_payload, BUILDER.finalize_payload):
        assert method(legacy, round_input, handoff, **kwargs)        # allow control
        with pytest.raises(LineageFault) as caught:
            method(legacy, round_input, handoff, **{**kwargs, field: value})
        assert caught.value.fault is fault
        with pytest.raises(LineageFault) as caught:
            method(legacy, None, handoff, **kwargs)
        assert caught.value.fault is SnapshotFault.MISSING
    other, other_handoff, *_ = fx.issue(fx.round6_records(), for_round=6)
    with pytest.raises(LineageFault):
        BUILDER.decide_payload(legacy, round_input, other_handoff, **kwargs)
    assert other is not round_input


def test_b2_a_legacy_payload_without_prior_summaries_is_refused():
    round_input, handoff, *_ = fx.issue((), for_round=1)
    kwargs = dict(expected_run_id=RUN, round_index=1, expected_policy_id=POLICY_1.policy_id,
                  open_required_work={})
    with pytest.raises(LineageContractError, match="prior_summaries"):
        BUILDER.decide_payload({"objective": "x"}, round_input, handoff, **kwargs)
    with pytest.raises(LineageContractError, match="lineage keys"):
        BUILDER.decide_payload({"prior_summaries": [], "intent_ledger": []}, round_input,
                               handoff, **kwargs)


# =========================================================================== B-1 I9


def _round_records(r: int) -> list:
    out = [record(r, 0, outcomes=[(f"k{r:02d}", Verdict.REVIEW, "R_X")] if r % 4 == 0 else (),
                  refs=(f"s{r - 2}_0",) if r % 5 == 0 and r > 2 else ())]
    if r % 3 == 0:
        out.append(skipped(r, 1, "budget"))
    if r % 7 == 0:
        out.append(record(r, 2, stop=StopReason.MAX_STEPS, detail="partial " * 40))
    return out


def _cut(text: str) -> str:
    """The serialized user message cut immediately before the ] that closes intent_ledger."""
    marker = '], "intent_ledger_total": '
    assert text.count(marker) == 1
    return text[: text.index(marker)]


@pytest.mark.parametrize("budget", [False, True])
def test_b1_whole_user_message_prefix_holds_over_sixty_rounds(budget):
    template = json.loads(fx.load_legacy("legacy_decide_round6")["user"])
    serialize = _json_text if budget else dumps
    host = fx.FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")])
    history: list = []
    previous_cut: str | None = None
    breaks = []
    for r in range(1, 61):
        if r == 30:
            host.register("w-10-0")         # re-projection: an old card becomes a tombstone
        legacy = {**template, "round_index": r,
                  "prior_decisions": [{"round_index": n, "action": "continue"}
                                      for n in range(1, r)]}
        text = serialize(build(tuple(history), r, host=host, read_accounts=True,
                               legacy=legacy))
        if previous_cut is not None and not text.startswith(previous_cut):
            breaks.append(r)
        previous_cut = _cut(text)
        history.extend(_round_records(r))
    # Holds at every append-only step; fails exactly at the re-projection step, then holds again.
    assert breaks == [30]


def test_b1_negative_control_the_property_is_not_vacuous():
    template = json.loads(fx.load_legacy("legacy_decide_round6")["user"])
    texts = [dumps(build(tuple(h), r, legacy={**template, "round_index": r}))
             for r, h in ((5, [record(n, 0) for n in range(1, 5)]),
                          (6, [record(n, 0) for n in range(1, 6)]))]
    assert texts[1].startswith(_cut(texts[0]))
    assert not texts[1].startswith(texts[0])           # round-varying keys follow the cut
    assert len(_cut(texts[1])) > len(_cut(texts[0]))


# =========================================================================== B-3 overlay rules


def test_b3_o1_recency_member_set():
    s = seg(tuple(record(r, 0) for r in range(1, 7)), 7)
    assert overlay_ids(s) == {"s4_0": ["o1"], "s5_0": ["o1"], "s6_0": ["o1"]}
    assert s["active_intent_contexts_total"] == 3


def test_b3_o3_window_and_resolution():
    shared = "/api/shared"
    base = record(3, 0, stop=StopReason.MAX_STEPS, subject_path=shared)
    assert overlay_ids(seg((base,), 7)) == {"s3_0": ["o3"]}          # 7 - 3 = 4
    assert overlay_ids(seg((base,), 8)) == {}                          # 8 - 3 = 5
    errors = record(3, 1, tool_errors=1)
    assert errors.error_code == "tool_errors"
    assert overlay_ids(seg((errors,), 7)) == {"s3_1": ["o3"]}
    # A later skipped or failed attempt does not resolve it.
    later_skip = skipped(4, 0, "budget", subject_path=shared)
    later_fail = record(4, 1, stop=StopReason.MAX_STEPS, subject_path=shared)
    s = seg((base, later_skip, later_fail), 7)
    assert overlay_ids(s) == {"s3_0": ["o3"], "s4_1": ["o1", "o3"]}
    # A later clean one with the same subject and profile resolves it.
    later_clean = record(4, 2, subject_path=shared)
    s = seg((base, later_skip, later_fail, later_clean), 7)
    assert overlay_ids(s) == {"s4_1": ["o1"], "s4_2": ["o1"]}
    # Control: a later clean record of another profile does not.
    other_profile = record(4, 2, subject_path=shared, profile="sqli_proof")
    s = seg((base, other_profile), 7)
    assert overlay_ids(s) == {"s3_0": ["o3"], "s4_2": ["o1"]}


def test_b3_o4_follows_the_open_work_input_not_clean():
    clean_old = record(1, 0)
    failed_old = record(1, 1, stop=StopReason.MAX_STEPS)
    records = (clean_old, failed_old)
    assert overlay_ids(seg(records, 7, open_work={"w": ("s1_0",)})) == {"s1_0": ["o4"]}
    assert overlay_ids(seg(records, 7, open_work={})) == {}
    assert overlay_ids(seg(records, 7, open_work={"w": ("s1_1",)})) == {"s1_1": ["o4"]}


def test_b3_o2_one_hop_from_a_candidate():
    records = (record(1, 0), record(2, 0, refs=("s1_0",)), record(6, 0, refs=("s2_0",)))
    assert overlay_ids(seg(records, 7)) == {"s2_0": ["o2"], "s6_0": ["o1"]}   # not s1_0


def test_b3_tombstones_private_and_skipped_records_are_never_candidates():
    host = fx.FakeLineageHost()
    host.register("w-6-1")
    private = fx.private_record(round_index=6, entry_seq=3, intent_id="p6")
    records = (
        record(6, 0, refs=("p6", "s6_1", "s6_2")), record(6, 1), skipped(6, 2, "budget"),
        private,
    )
    s = seg(records, 7, host=host, open_work={"w": ("p6", "s6_1", "s6_2")})
    assert overlay_ids(s) == {"s6_0": ["o1"]}
    assert [card["end"] for card in s["intent_ledger"]] == [
        "completed", "redacted", "skipped:budget", "private_completed"]
    assert s["active_intent_contexts_total"] == 1


# =========================================================================== B-4 overlay bound


def test_b4_seventeen_latest_round_intents_keep_sixteen():
    s = seg(tuple(record(9, n, detail="") for n in range(17)), 10)
    assert [item["id"] for item in s["active_intent_contexts"]] == [
        f"s9_{n}" for n in range(1, 17)]                    # the lowest entry_seq is dropped
    assert s["active_intent_contexts_omitted"] == {
        "o4": 0, "o3": 0, "o1_latest": 1, "o1_older": 0, "o2": 0, "detail_trimmed": 0}
    assert s["active_intent_contexts_total"] == 17


def test_b4_thirty_mixed_candidates_follow_the_rank_table():
    records = (
        [record(1, n) for n in range(5)]                                     # O4, rank 1
        + [record(2, n) for n in range(4)]                                   # O2 only, rank 5
        + [record(7, n, stop=StopReason.MAX_STEPS) for n in range(5)]        # O3 (+O1), rank 2
        + [record(8, n) for n in range(8)]                                   # O1 older, rank 4
        + [record(9, n, refs=(f"s2_{n}",) if n < 4 else ()) for n in range(8)]  # O1 latest
    )
    open_work = {"w": tuple(f"s1_{n}" for n in range(5))}
    s = seg(tuple(records), 10, open_work=open_work)
    # Hand-computed: 5 O4 + 5 O3 + the 6 newest round-9 records (entry_seq 7..2).
    expected = ([f"s1_{n}" for n in range(5)] + [f"s7_{n}" for n in range(5)]
                + [f"s9_{n}" for n in range(2, 8)])
    assert [item["id"] for item in s["active_intent_contexts"]] == expected     # ledger order
    assert s["active_intent_contexts_omitted"] == {
        "o4": 0, "o3": 0, "o1_latest": 2, "o1_older": 8, "o2": 4, "detail_trimmed": 0}
    assert s["active_intent_contexts_total"] == 30
    by_id = overlay_ids(s)
    assert by_id["s1_0"] == ["o4"] and by_id["s7_0"] == ["o1", "o3"]
    check_identities(s)


def test_b4_byte_overflow_trims_detail_from_the_worst_rank_first():
    records = tuple(record(9, n, detail="x" * 4000) for n in range(16))
    s = seg(records, 10)
    items = s["active_intent_contexts"]
    assert len(items) == 16 and s["active_intent_contexts_total"] == 16
    assert len(dumps(items).encode()) <= MAX_OVERLAY_BYTES
    trimmed = [item["id"] for item in items if item["detail_omitted_bytes"]]
    n = s["active_intent_contexts_omitted"]["detail_trimmed"]
    assert n == len(trimmed) > 0
    # Worst rank first: among equal ranks the lowest entry_seq ranks worst.
    assert trimmed == [f"s9_{k}" for k in range(n)]
    for item in items:
        if item["detail_omitted_bytes"]:
            assert item["detail_text"] == "x" * 1200 and item["detail_omitted_bytes"] == 2800
        else:
            assert item["detail_text"] == "x" * 4000
    assert sum(s["active_intent_contexts_omitted"][k] for k in DROP_KEYS) == 0


def test_b4_overflow_that_trimming_cannot_fix_drops_from_the_worst_rank(monkeypatch):
    records = (record(1, 0, detail="o" * 1500), record(8, 0, detail="e" * 1500),
               *(record(9, n, detail="d" * 1500) for n in range(4)))
    unbounded = seg(records, 10, open_work={"w": ("s1_0",)})
    sizes = [len(dumps([item]).encode()) for item in unbounded["active_intent_contexts"]]
    limit = 3 * (max(sizes) - 1500) + 4          # room for about three records without detail
    monkeypatch.setattr(lp, "MAX_OVERLAY_BYTES", limit)
    s = seg(records, 10, open_work={"w": ("s1_0",)})
    items = s["active_intent_contexts"]
    omitted = s["active_intent_contexts_omitted"]
    assert len(dumps(items).encode()) <= limit
    assert omitted["detail_trimmed"] > 0                     # trimmed before anything dropped
    # Rank order: s1_0 (o4), s9_3..s9_0 (o1_latest), s8_0 (o1_older). Kept is a prefix of it.
    rank_order = ["s1_0", "s9_3", "s9_2", "s9_1", "s9_0", "s8_0"]
    kept = [item["id"] for item in items]
    assert set(kept) == set(rank_order[: len(kept)]) and "s1_0" in kept
    dropped = rank_order[len(kept):]
    assert omitted["o1_older"] == ("s8_0" in dropped)
    assert omitted["o1_latest"] == sum(1 for d in dropped if d.startswith("s9_"))
    assert omitted["o4"] == 0
    assert s["active_intent_contexts_total"] == 6
    check_identities(s)


# =========================================================================== B-5 registries


def _matrix(segment):
    facts = segment["pinned_facts"]
    rows = facts["test_matrix"]
    return ([r for r in rows if not r.get("fold")], [r for r in rows if r.get("fold")],
            facts["test_matrix_omitted_count"], facts["test_matrix_total"])


def _outcome_records(spec, *, round_index: int, profile: str, verdict: Verdict, start: int):
    """Records of `spec` outcome rows (8 per record) with unique checks from `start`."""
    out, n = [], 0
    while n < spec:
        rows = [(f"c{start + n + j:03d}", verdict, "R") for j in range(min(8, spec - n))]
        out.append((round_index, profile, rows))
        n += len(rows)
    return out


def _from_specs(specs):
    seqs: dict[int, int] = {}
    records = []
    for round_index, profile, rows in sorted(specs, key=lambda s: s[0]):
        seq = seqs.get(round_index, 0)
        seqs[round_index] = seq + 1
        records.append(record(round_index, seq, profile=profile, outcomes=rows))
    return tuple(records)


def test_b5_matrix_100_fail_100_review_one_profile():
    plain, folds, omitted, total = _matrix(seg(fx.fold_example_records(), 6))
    assert total == 200 and omitted == 0 and len(plain) == 130 and len(plain) + len(folds) == 131
    assert sum(1 for r in plain if r["verdict"] == "FAIL") == 100
    reviews = [r for r in plain if r["verdict"] == "REVIEW"]
    assert len(reviews) == 30 and min(r["round"] for r in reviews) >= 3   # the 30 newest
    assert folds == [{"fold": True, "verdict": "REVIEW", "profile": "general", "count": 70}]


def test_b5_matrix_200_fail_one_profile():
    records = _from_specs(_outcome_records(200, round_index=3, profile="general",
                                           verdict=Verdict.FAIL, start=0))
    plain, folds, omitted, total = _matrix(seg(records, 4))
    assert (len(plain), total, omitted) == (130, 200, 0)
    assert folds == [{"fold": True, "verdict": "FAIL", "profile": "general", "count": 70}]


def _twenty_one_group_records():
    profiles = sorted(SHARING_PROFILES)
    # The fixture builder's own check: only the seven sharing profiles produce outcomes, so at
    # most 7 x 3 = 21 (verdict, profile) groups exist; a private profile has no outcome path.
    assert len(profiles) == 7
    with pytest.raises(LineageContractError):
        record(2, 99, profile="document_reader", outcomes=[("cx", Verdict.FAIL, "R")])
    specs = _outcome_records(130, round_index=10, profile="general", verdict=Verdict.FAIL,
                             start=0)
    n = 130
    for verdict, per in ((Verdict.FAIL, 1), (Verdict.REVIEW, 4), (Verdict.PASS, 5)):
        for profile in profiles:
            specs += _outcome_records(per, round_index=2, profile=profile, verdict=verdict,
                                      start=n)
            n += per
    assert n == 200
    return _from_specs(specs)


def test_b5_matrix_21_reachable_groups_20_folds_one_omitted_group():
    plain, folds, omitted, total = _matrix(seg(_twenty_one_group_records(), 11))
    assert total == 200 and len(plain) == 130
    assert all(r["verdict"] == "FAIL" and r["round"] == 10 for r in plain)
    assert len(folds) == 20 and sum(f["count"] for f in folds) == 65
    assert len(plain) + len(folds) == 150
    profiles = sorted(SHARING_PROFILES)
    expected = ([("FAIL", p, 1) for p in profiles] + [("REVIEW", p, 4) for p in profiles]
                + [("PASS", p, 5) for p in profiles[:-1]])
    assert [(f["verdict"], f["profile"], f["count"]) for f in folds] == expected
    assert profiles[-1] == "xss_proof" and omitted == 5       # the one group (PASS, xss_proof)
    assert len(plain) + sum(f["count"] for f in folds) + omitted == total


def test_b5_matrix_exactly_150_rows_are_all_plain_and_ties_order_by_key():
    records = _from_specs(_outcome_records(150, round_index=3, profile="general",
                                           verdict=Verdict.REVIEW, start=0))
    plain, folds, omitted, total = _matrix(seg(records, 4))
    assert (len(plain), folds, omitted, total) == (150, [], 0, 150)
    # One verdict, one round: the order is subject, check, profile ascending by bytes.
    keys = [(r["subject"].encode(), r["check"].encode(), r["profile"].encode()) for r in plain]
    assert keys == sorted(keys)
    assert len({r["subject"] for r in plain}) > 1


def test_b5_matrix_keeps_the_latest_outcome_per_key_and_counts_attempts():
    path = "/api/same"
    records = (record(1, 0, subject_path=path, outcomes=[("sqli", Verdict.REVIEW, "A")]),
               record(2, 0, subject_path=path, outcomes=[("sqli", Verdict.FAIL, "B")]),
               record(3, 0, subject_path=path, outcomes=[("xss", Verdict.PASS, "C")]))
    plain, *_ = _matrix(seg(records, 4))
    assert [(r["check"], r["verdict"], r["reason_code"], r["intent_id"], r["attempts"])
            for r in plain] == [("sqli", "FAIL", "B", "s2_0", 2), ("xss", "PASS", "C", "s3_0", 1)]


def _blocker_inputs(assurance: bool):
    return (
        record(1, 0, activities=[("http_request", ToolStatus.BLOCKED)], assurance=assurance,
               outcomes=[("sqli", Verdict.FAIL, "SQLI_ERROR_TEXT")]),
        skipped(1, 1, "permission_denied", assurance=assurance),
        record(1, 2, activities=[("made_up_tool", ToolStatus.UNKNOWN_TOOL)], assurance=assurance),
        skipped(1, 3, "input_unavailable", assurance=assurance),
    )


def test_b5_one_input_per_class_gives_its_row_and_fixed_retry_text():
    records = (
        record(1, 0, activities=[("http_request", ToolStatus.BLOCKED)]),
        skipped(2, 0, "permission_denied"),
        record(3, 0, outcomes=[("sqli", Verdict.REVIEW, "BLOCKED_BY_WAF")]),
        record(4, 0, outcomes=[("sqli", Verdict.REVIEW, "BASELINE_UNREACHABLE")]),
        record(5, 0, activities=[("made_up_tool", ToolStatus.UNKNOWN_TOOL)]),
        skipped(6, 0, "input_unavailable"),
    )
    rows = seg(records, 7)["pinned_facts"]["blockers"]
    assert [(r["class"], r["code"], r["last_round"], r["retry"]) for r in rows] == [
        ("tool_unavailable", "input_unavailable", 6, RETRY["tool_unavailable"]),
        ("tool_unavailable", "unknown_tool", 5, RETRY["tool_unavailable"]),
        ("baseline_unreachable", "BASELINE_UNREACHABLE", 4, RETRY["baseline_unreachable"]),
        ("waf", "BLOCKED_BY_WAF", 3, RETRY["waf"]),
        ("permission_denied", "permission_denied", 2, RETRY["permission_denied"]),
        ("policy_blocked", "http_request", 1, RETRY["policy_blocked"]),
    ]
    assert rows[-1] == {
        "scope": ORIGIN + "/api/r1/e0", "class": "policy_blocked", "code": "http_request",
        "count": 1, "first_round": 1, "last_round": 1, "intent_ids": ["s1_0"],
        "retry": RETRY["policy_blocked"]}


def test_b5_equal_last_round_orders_by_class_then_code_then_scope():
    records = (
        record(5, 0, activities=[("b_tool", ToolStatus.BLOCKED), ("a_tool", ToolStatus.BLOCKED)],
               subject_path="/b"),
        record(5, 1, activities=[("a_tool", ToolStatus.BLOCKED)], subject_path="/a"),
        skipped(5, 2, "permission_denied", subject_path="/0"),
    )
    rows = seg(records, 6)["pinned_facts"]["blockers"]
    assert [(r["class"], r["code"], r["scope"]) for r in rows] == [
        ("policy_blocked", "a_tool", ORIGIN + "/a"),
        ("policy_blocked", "a_tool", ORIGIN + "/b"),
        ("policy_blocked", "b_tool", ORIGIN + "/b"),
        ("permission_denied", "permission_denied", ORIGIN + "/0"),
    ]


def test_b5_blocker_group_counts_rounds_and_newest_three_ids():
    path = "/api/x"
    records = tuple(record(r, 0, activities=[("t", ToolStatus.BLOCKED)], subject_path=path)
                    for r in (1, 2, 3, 4))
    (row,) = seg(records, 5)["pinned_facts"]["blockers"]
    assert (row["count"], row["first_round"], row["last_round"], row["intent_ids"]) == (
        4, 1, 4, ["s4_0", "s3_0", "s2_0"])


def test_b5_forty_one_groups_give_forty_rows_and_one_omitted():
    records = tuple(record(r, 0, activities=[(f"t{r:02d}", ToolStatus.BLOCKED)])
                    for r in range(1, 42))
    facts = seg(records, 42)["pinned_facts"]
    assert (len(facts["blockers"]), facts["blockers_total"], facts["blockers_omitted_count"]) == (
        40, 41, 1)
    assert facts["blockers"][0]["code"] == "t41" and facts["blockers"][-1]["code"] == "t02"


def test_b5_no_policy_states_nothing_assessed_or_derived():
    legacy = json.loads(fx.load_legacy("legacy_decide_round2")["user"])
    payload = build(_blocker_inputs(False), 2, assurance=False, legacy=legacy)
    facts = payload["pinned_facts"]
    assert facts == {
        "accounts_available": False, "accounts": [], "accounts_total": 0,
        "accounts_omitted_count": 0,
        "test_matrix_available": False, "test_matrix": [], "test_matrix_total": 0,
        "test_matrix_omitted_count": 0,
        "blockers_available": False, "blockers": [], "blockers_total": 0,
        "blockers_omitted_count": 0,
    }
    for card in payload["intent_ledger"]:
        assert (card["outcomes"], card["outcomes_omitted"], card["blockers"],
                card["blockers_omitted"]) == ([], 0, [], 0)
    for item in payload["active_intent_contexts"]:
        assert item["outcomes"] == [] and item["outcomes_available"] is False
    assert payload["findings"] == legacy["findings"]
    assert payload["incomplete_work"] == legacy["incomplete_work"]
    # Policy-present control: the same input yields the rows not read from outcomes.
    control = seg(_blocker_inputs(True), 2)["pinned_facts"]
    assert control["blockers_available"] and control["test_matrix_available"]
    assert {r["class"] for r in control["blockers"]} == {
        "policy_blocked", "permission_denied", "tool_unavailable"}
    assert control["test_matrix_total"] == 1


def test_b5_unresolved_caps_at_32_and_counts_excluded_and_malformed_ids():
    work = dict(fx.OVER_CAPS_WORK)                         # 40 entries, spec order
    host = fx.FakeLineageHost()
    host.add_secret("work_05")
    s = seg((), 1, host=host, open_work=work)
    unresolved = s["lineage_unresolved"]
    expected = [[f"work_{n:02d}", 2] for n in range(33) if n != 5]
    assert unresolved["open_required_work"] == expected
    assert (unresolved["open_required_work_total"],
            unresolved["open_required_work_omitted"]) == (40, 8)
    assert "work_05" not in dumps(s)
    s = seg((), 1, open_work={"bad id": ("a",), "ok_id": ("a", "b", "c")})["lineage_unresolved"]
    assert s["open_required_work"] == [["ok_id", 3]] and s["open_required_work_omitted"] == 1
    # Allow control: without the secret the entry is emitted.
    s = seg((), 1, open_work=work)
    assert ["work_05", 2] in s["lineage_unresolved"]["open_required_work"]


def test_b5_incomplete_intent_count_reads_skip_kind_and_error_code():
    records = (record(1, 0), record(1, 1, stop=StopReason.MAX_STEPS), skipped(1, 2, "budget"),
               record(1, 3, tool_errors=1))
    assert seg(records, 2)["lineage_unresolved"]["incomplete_intent_count"] == 3


def test_b5_accounts_without_a_reader_are_unavailable():
    facts = seg(fx.round6_records(), 6, host=fx.FakeLineageHost(accounts=None),
                read_accounts=True)["pinned_facts"]
    assert (facts["accounts_available"], facts["accounts"], facts["accounts_total"],
            facts["accounts_omitted_count"]) == (False, [], 0, 0)
    over = seg((), 1, host=fx.FakeLineageHost(accounts=fx.over_caps_accounts()),
               read_accounts=True)["pinned_facts"]
    assert (len(over["accounts"]), over["accounts_total"], over["accounts_omitted_count"]) == (
        32, 33, 1)


def test_b5_empty_first_round_flags_come_from_the_bit_alone():
    lines = fx.load_wire_lines()
    for assurance, decide_w, finalize_w in ((True, "W-1", "W-2"), (False, "W-9", "W-10")):
        d = seg((), 1, assurance=assurance, accounts=fx.empty_accounts(1))
        f = seg((), 1, assurance=assurance, decide=False, accounts=fx.empty_accounts(1))
        assert dumps(d) == lines[decide_w]["line"]
        assert dumps(f) == lines[finalize_w]["line"]
        # Not read from policy_id, nor from the legacy payload.
        other_policy = fx.identity_only_policy()
        assert other_policy.policy_id != POLICY_1.policy_id
        assert seg((), 1, assurance=assurance, accounts=fx.empty_accounts(1),
                   policy=other_policy) == d
        noisy = {"prior_summaries": [{"required_work_clean": True}], "assurance": not assurance,
                 "findings": [{"verdict": "FAIL"}], "test_matrix_available": not assurance}
        assert segment_of(build((), 1, assurance=assurance, accounts=fx.empty_accounts(1),
                                legacy=noisy)) == d
    # Records: the bit wins over what the records hold.
    s = seg(fx.round6_records(), 6, read_accounts=True,
            host=fx.FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")]))
    assert s["pinned_facts"]["test_matrix_available"] is True
    s = seg(fx.round2_records(assurance=False), 2, assurance=False)
    assert s["pinned_facts"]["test_matrix_available"] is False


def test_b5_finalize_has_no_accounts_keys_and_the_same_tail():
    host = fx.FakeLineageHost(accounts=[(ORIGIN, "alice", "lease_fresh")])
    d = seg(fx.round6_records(), 6, host=host, read_accounts=True)
    f = seg(fx.round6_records(), 6, decide=False)
    assert list(f["pinned_facts"]) == [k for k in d["pinned_facts"] if not k.startswith("accounts")]
    assert {k: v for k, v in d["pinned_facts"].items() if not k.startswith("accounts")} == (
        f["pinned_facts"])


def test_b5_a_wire_integer_over_the_bound_fails_closed(monkeypatch):
    monkeypatch.setattr(lp, "MAX_WIRE_INT", 2)
    with pytest.raises(LineageContractError, match="outside"):
        seg(fx.round6_records(), 6)


# =========================================================================== B-6 I3, I6


EXCLUDED = {"worker_label": f"{RUN}-alice", "experiment": "experiment_auth",
            "ui": "ui-phpsessid", "secret": "s3cr3tvalue"}


def _seeded_r5(slot: str, value: str):
    r3, _, r5x = fx.round6_records()
    summary, task, finding = fx.R5_SUMMARY, fx.R5_PARAMS_LINEAGE, fx.R5_FINDING
    masked = ("call_17", "call_18")
    if slot == "final_text":
        summary = replace(summary, final_text=f"detail {value} here")
    elif slot == "label":
        task = replace(task, intent=f"probe {value} here")
    elif slot == "target_path":
        task = replace(task, target=f"https://bank.example/api/{value}/x")
    elif slot == "reason_code":
        finding = replace(finding, reason_code=value)
    elif slot == "pointer_id":
        masked = ("call_17", value)
    summary = replace(summary, findings=(finding,))
    r5 = build_record(
        root_run_id=RUN, round_index=5, entry_seq=0, attempt=1, task=task, summary=summary,
        artifact=fx.artifact_for(summary, masked),
        vulnerabilities=[fx.vulnerability(task.id, "w-9f0c", finding, fx.R5_ASSESSMENT)],
        assurance_policy_present=True,
    )
    return r3, r5, r5x


@pytest.mark.parametrize("source", sorted(EXCLUDED))
@pytest.mark.parametrize("slot", ["final_text", "label", "target_path", "reason_code",
                                  "pointer_id", "required_work", "account_alias"])
def test_b6_seeded_values_never_reach_a_lineage_key(slot, source):
    value = EXCLUDED[source]
    records = fx.round6_records() if slot in ("required_work", "account_alias") else (
        _seeded_r5(slot, value))
    accounts = [(ORIGIN, "bob", "lease_fresh")]
    if slot == "account_alias":
        accounts.append((ORIGIN, value, "lease_fresh"))
    work = {"login_and_list": ("r6_login", "r6_list")}
    if slot == "required_work":
        work = {value: ("a1", "a2"), **work}

    def lineage_text(exclude: bool) -> str:
        host = fx.FakeLineageHost(accounts=accounts)
        if exclude and source == "secret":
            host.add_secret(value)              # a run secret, with no capture involved
        elif exclude:
            host.register(value)
        legacy = json.loads(fx.load_legacy("legacy_decide_round6")["user"])
        payload = build(records, 6, host=host, read_accounts=True, open_work=work,
                        legacy=legacy)
        return dumps(segment_of(payload))

    text = lineage_text(True)
    assert value not in text and value.lower() not in text
    control = lineage_text(False)
    assert value in control or value.lower() in control   # emitted when not excluded


# =========================================================================== B-7 prompts


LINEAGE_FILES = ("iterative_system_lineage.md", "required_work_terminal_lineage.md",
                 "oracle_guidance_lineage.md", "intent_lineage_guidance.md")
# Iteration 16 slice P1 (prompts/CHANGELOG.md 2026-12-09 entry, not the Wave 2 one).
ITER16_LINEAGE_FILES = ("sqli_guidance_lineage.md",)
LEGACY_PROMPTS = ("planner/iterative_system.md", "planner/required_work_terminal.md",
                  "planner/oracle_guidance.md", "planner/sqli_guidance.md")


def test_b7_prompt_names_per_mode():
    assert lineage_prompt_names(CONTEXT_MODE_LEGACY) == {n: n for n in LEGACY_PROMPTS}
    assert lineage_prompt_names(CONTEXT_MODE_INTENT_LINEAGE) == {
        "planner/iterative_system.md": "planner/iterative_system_lineage.md",
        "planner/required_work_terminal.md": "planner/required_work_terminal_lineage.md",
        "planner/oracle_guidance.md": "planner/oracle_guidance_lineage.md",
        "planner/sqli_guidance.md": "planner/sqli_guidance_lineage.md",
    }
    for bad in ("x", None, 1, "LEGACY"):
        with pytest.raises(ValueError, match="context_mode must be one of"):
            lineage_prompt_names(bad)
    assert decision_retry_id_sentence(CONTEXT_MODE_LEGACY) == (
        "Use new intent IDs that do not appear in prior_decisions or executed_intent_ids.")
    assert decision_retry_id_sentence(CONTEXT_MODE_INTENT_LINEAGE) == (
        "Use new intent IDs that do not appear in prior_decisions or intent_ledger.")
    # The legacy sentence is the one planning.py of the base commit sends.
    planning = subprocess.run(
        ["git", "show", f"{fx.BASE_COMMIT}:src/base_harness/planner/planning.py"], cwd=ROOT,
        capture_output=True, text=True, check=True).stdout
    assert '"Use new intent IDs that do not appear in prior_decisions or "' in planning
    assert '"executed_intent_ids.",' in planning


def test_b7_lineage_files_name_no_removed_key_and_keep_the_placeholders():
    import re

    planner = prompts_root() / "planner"
    for name in (*LINEAGE_FILES, *ITER16_LINEAGE_FILES):
        text = (planner / name).read_text("utf-8")
        assert text.strip() and not text.endswith("\n\n"), name
        assert "prior_summaries" not in text and "executed_intent_ids" not in text, name
    for legacy, lineage in lineage_prompt_names(CONTEXT_MODE_INTENT_LINEAGE).items():
        def holes(name):
            return set(re.findall(r"{{(w+)}}", (prompts_root() / name).read_text("utf-8")))

        assert holes(legacy) == holes(lineage), lineage
    oracle = (planner / "oracle_guidance_lineage.md").read_text("utf-8")
    assert "auth_context_id" not in oracle
    assert "account alias from pinned_facts.accounts" in oracle
    assert "Never write an auth context ID." in oracle
    guidance = load_prompt(lp.INTENT_LINEAGE_GUIDANCE_PROMPT)
    for term in ("intent_ledger", "active_by", "attempt", "suppressed", "redacted",
                 "prior_intent_refs", "reference header", "findings", "test_matrix",
                 "accounts", "scheduling hint"):
        assert term in guidance, term


def test_b7_card_override_text_and_application():
    assert lineage_profile_card_overrides() == {
        "pentest_oracle": {"prerequisites": ORACLE_PREREQUISITES}}
    first = lineage_profile_card_overrides()
    first["pentest_oracle"]["prerequisites"] = "mutated"
    assert lineage_profile_card_overrides()["pentest_oracle"]["prerequisites"] == (
        ORACLE_PREREQUISITES)
    field = {"x-capability-digest": "d", "enum": ["general", "pentest_oracle"],
             "x-available_profiles": [
                 {"id": "general", "prerequisites": "g"},
                 {"id": "pentest_oracle", "purpose": "p", "prerequisites": "old"}]}
    before = copy.deepcopy(field)
    out = apply_profile_card_overrides(field)
    assert field == before
    assert out == {**before, "x-available_profiles": [
        {"id": "general", "prerequisites": "g"},
        {"id": "pentest_oracle", "purpose": "p", "prerequisites": ORACLE_PREREQUISITES}]}


def _composed_system(monkeypatch, mode: str) -> str:
    """The decide system prompt through the real `build_decision_messages`, with slice A's two
    call sites (prompt names, card override) simulated on the names iterative.py imports."""
    if mode == CONTEXT_MODE_INTENT_LINEAGE:
        names = lineage_prompt_names(mode)
        real_load, real_field = iterative.load_prompt, iterative.planner_profile_field
        monkeypatch.setattr(iterative, "load_prompt",
                            lambda name, /, **values: real_load(names.get(name, name), **values))
        monkeypatch.setattr(iterative, "planner_profile_field",
                            lambda snapshot: apply_profile_card_overrides(real_field(snapshot)))
    state = fx.state_round6()
    messages = iterative.build_decision_messages(
        fx.SPEC, state, fx.fixture_registry(), LoopLimits(), 6,
        iterative.compute_budgets(fx.SPEC, state, None, None, None),
    )
    return messages[0].content


def _oracle_card(system: str) -> dict[str, Any]:
    schema = json.loads(system[system.rindex("Schema: ") + len("Schema: "):].split("\n")[0])
    found = []

    def walk(node):
        if isinstance(node, dict):
            for card in node.get("x-available_profiles", []):
                if card.get("id") == "pentest_oracle":
                    found.append((node["x-capability-digest"], card))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(schema)
    assert len(found) == 1
    return {"digest": found[0][0], **found[0][1]}


def test_b7_composed_lineage_system_prompt(monkeypatch):
    legacy = _composed_system(monkeypatch, CONTEXT_MODE_LEGACY)
    # Control: the legacy composition is the recorded 298520b system prompt, byte for byte.
    assert legacy == fx.load_legacy("legacy_decide_round6")["system"]
    lineage = _composed_system(monkeypatch, CONTEXT_MODE_INTENT_LINEAGE)
    card, legacy_card = _oracle_card(lineage), _oracle_card(legacy)
    assert card["prerequisites"] == ORACLE_PREREQUISITES
    assert "auth_context_id" not in json.dumps(card)
    assert "auth_context_id" in legacy_card["prerequisites"]
    assert card["digest"] == legacy_card["digest"]                 # capability snapshot same
    assert {k: v for k, v in card.items() if k != "prerequisites"} == {
        k: v for k, v in legacy_card.items() if k != "prerequisites"}
    for removed in ("prior_summaries", "executed_intent_ids"):
        assert removed in legacy and removed not in lineage
    for term in ("intent_ledger", "active_intent_contexts", "lineage_unresolved",
                 "pinned_facts"):
        assert term in lineage
    assert "lineage_unresolved.open_required_work" in lineage   # required_work_terminal variant


def test_b7_legacy_prompts_and_profile_are_byte_identical_to_the_base_commit():
    paths = [f"prompts/{name}" for name in LEGACY_PROMPTS] + [
        "profiles/workers/pentest_oracle.json"]
    tracked = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", fx.BASE_COMMIT, "prompts/planner"],
        cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    paths += [p for p in tracked if p not in paths]
    assert not any(Path(p).name in (*LINEAGE_FILES, *ITER16_LINEAGE_FILES) for p in tracked)
    # Iter42 slice 2 rewrote these three on purpose (prompts/CHANGELOG.md 2026-12-12 Iter42
    # Slice 2: action=ensure guidance, verifier_baseline on pentest_oracle); the rest stay pinned.
    iter42_slice2 = {"profiles/workers/pentest_oracle.json", "prompts/planner/login_guidance.md",
                     "prompts/planner/bola_guidance.md"}
    assert iter42_slice2 <= set(paths)
    for path in (p for p in paths if p not in iter42_slice2):
        base = subprocess.run(["git", "show", f"{fx.BASE_COMMIT}:{path}"], cwd=ROOT,
                              capture_output=True, check=True).stdout
        assert (ROOT / path).read_bytes() == base, path


def test_b7_changelog_records_the_lineage_prompts():
    text = (ROOT / "prompts" / "CHANGELOG.md").read_text("utf-8")
    entry = text[text.index("## 2026-12-08 intent-lineage"):]
    entry = entry[: entry.index("\n## ", 1)]
    for name in LINEAGE_FILES:
        assert f"prompts/planner/{name}" in entry, name
    assert "lineage_profile_card_overrides()" in entry


# =========================================================================== P1-7, egress


def test_p1_7_o3_and_rollup_follow_vis_for_a_shareable_errored_record():
    errored = record(3, 1, tool_errors=1)
    failed = record(3, 2, stop=StopReason.MAX_STEPS)
    assert (errored.visibility.value, errored.card.clean, errored.error_code) == (
        "shareable", False, "tool_errors")
    s = seg((errored, failed), 7)
    assert overlay_ids(s) == {"s3_1": ["o3"], "s3_2": ["o3"]}        # still retryable
    cards = {card["id"]: card for card in s["intent_ledger"]}
    assert (cards["s3_1"]["vis"], cards["s3_1"]["clean"]) == ("shareable", False)
    assert (cards["s3_2"]["vis"], cards["s3_2"]["clean"]) == ("not_clean", False)
    from base_harness.context_compaction import _lineage_rollup
    assert _lineage_rollup([cards["s3_1"], cards["s3_2"]])["not_clean"] == 1


def _legacy_with_decisions(*ids: str) -> dict[str, Any]:
    return {
        "objective": "o",
        "prior_summaries": [],
        "prior_decisions": [
            {"round_index": 1, "action": "continue", "summary": "s", "intent_ids": list(ids)},
            {"round_index": 2, "action": "continue", "summary": "t", "intent_ids": []},
        ],
        "executed_intent_ids": list(ids),
        "round_index": 5,
    }


@pytest.mark.parametrize("decide", [True, False])
def test_prior_decisions_intent_ids_drop_a_late_registered_secret_id(decide):
    # Review (independent egress defect): an ID accepted in round 1 and fingerprinted later must
    # leave the copied legacy prior_decisions together with its ledger card.
    late = record(1, 0, intent_id="r1_lateq9tok")
    kept = record(1, 1, intent_id="r1_kept")
    legacy = _legacy_with_decisions("r1_lateq9tok", "r1_kept")
    control = build((late, kept), 5, decide=decide, legacy=legacy)
    assert control["prior_decisions"] == legacy["prior_decisions"]       # allow control
    host = fx.FakeLineageHost()
    host.add_secret("lateq9tok")                                         # registered late
    payload = build((late, kept), 5, decide=decide, legacy=legacy, host=host)
    text = json.dumps(payload)
    assert "lateq9tok" not in text
    assert payload["prior_decisions"][0]["intent_ids"] == ["r1_kept"]
    assert [c["id"] for c in payload["intent_ledger"]] == ["", "r1_kept"]   # tombstone
    assert legacy["prior_decisions"][0]["intent_ids"] == ["r1_lateq9tok", "r1_kept"]
    # Under a coverage gap with no known match the IDs survive (design 2.3 liveness).
    gap = build((late, kept), 5, decide=decide, legacy=legacy,
                host=fx.FakeLineageHost(complete=False))
    assert gap["prior_decisions"] == legacy["prior_decisions"]


def test_prior_decisions_intent_ids_drop_an_id_whose_record_is_a_tombstone():
    # The ID itself matches nothing, but its record is tombstoned by its worker run ID.
    late = record(1, 0, intent_id="r1_plain")
    host = fx.FakeLineageHost()
    host.register("w-1-0")
    legacy = _legacy_with_decisions("r1_plain", "r9_unrecorded")
    payload = build((late,), 5, legacy=legacy, host=host)
    assert payload["intent_ledger"][0]["id"] == ""
    assert payload["prior_decisions"][0]["intent_ids"] == ["r9_unrecorded"]
