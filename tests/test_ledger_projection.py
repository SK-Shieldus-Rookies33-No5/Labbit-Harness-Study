"""Iteration 49 Track A: the `LedgerProjector` seam and the stable-prefix ledger projection.

Contract owners: `planner/projection.py` (`SlidingWindowProjector`, `StablePrefixProjector`), the
projector call in `planner/iterative.py` (`build_decision_messages`) and the `ledger_projector`
argument of `Planner` (`planner/planning.py`). What a failure means for a user: the default
planner view of a long intent-lineage run changes its bytes (breaking recorded fixtures and the
prompt cache); an opt-in stable-prefix run rewrites an old folded round (losing the cached
prefix), folds work that is still open, or restores a round whose cards no longer match what
was folded.

Expected values come from the inputs written in each test (which rounds are old, settled,
unresolved, pinned or linked to an open requirement) and from the Iteration 49 brief (protect the
newest 2 rounds, fold only past the byte threshold, one recall per turn), never from the
projection code. The sliding-window reference is the unchanged `fold_planner_ledger`.

Scripted models only: nothing here shows a provider's prompt cache hit rate (AGENTS.md).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from typing import Any

import lineage_fakes as fx
import pytest
from test_intent_lineage_integration import (
    HOST,
    LINEAGE,
    TARGET,
    RoundPlanner,
    ScriptWorker,
    _registry,
)
from test_planner_context_folding import (
    BLOCKED,
    NOT_CLEAN,
    OPEN_WORK,
    REVIEW_OPEN,
    REVIEW_RESOLVED,
    SKIPPED,
    _fill,
    long_run,
    unfolded,
)

from base_harness.context_compaction import _cap_tail, _hard_bound, compact_planner_payload
from base_harness.engine import ExplorationEngine
from base_harness.lineage_pkg_bridge import build_planner_overview
from base_harness.planner import Planner
from base_harness.planner.ledger_folding import FOLDED_SUMMARY_KEY, fold_planner_ledger
from base_harness.planner.projection import (
    RECALLED_KEY,
    LedgerProjector,
    SlidingWindowProjector,
    StablePrefixProjector,
)
from base_harness.types import AssurancePolicy, ObjectiveSpec, RunConstraints, ScopeSpec
from base_harness.worker_profiles import load_snapshot

# `long_run` (test_planner_context_folding's fixture) holds an unresolved card in rounds 2-6:
# s2_3 REVIEW, s3_3 REVIEW (later settled again by s7_3, which the stable projector does not
# count as closing it), s4_4 blocked, s5_4 not clean, s6_4 skipped. s1_0 is pinned by the caller
# and the builder's overlay keeps the newest three rounds' records active (pinned).
PINS = {OPEN_WORK}
RUN, PLAN = 12, 13          # rounds 1-12 ran; 10-12 are in the overlay, 11-12 are recent
FOLDABLE = [7, 8, 9]


def wire(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def markers(payload: dict[str, Any]) -> dict[int, dict[str, Any]]:
    return {row["folded_round"]: row for row in payload["intent_ledger"]
            if isinstance(row, dict) and "folded_round" in row}


def full_cards(payload: dict[str, Any], rnd: int) -> list[dict[str, Any]]:
    return [card for card in payload["intent_ledger"] if card.get("round") == rnd]


def digest(cards: list[dict[str, Any]]) -> str:
    text = json.dumps(cards, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def project(projector, records, planning, **kwargs):
    kwargs.setdefault("pinned_ids", PINS)
    return projector.project(unfolded(records, planning), current_round=planning, **kwargs)


# ========================================================================= SlidingWindowProjector


@pytest.mark.parametrize("minimal", [False, True])
@pytest.mark.parametrize("planning", [3, 7, 12, 25])
def test_sliding_window_is_fold_planner_ledger_byte_for_byte(planning, minimal):
    records = long_run(planning - 1)
    expected = fold_planner_ledger(unfolded(records, planning), planning_round=planning,
                                   pinned_intent_ids=PINS, minimal=minimal)
    actual = project(SlidingWindowProjector(), records, planning, minimal=minimal,
                     threshold_bytes=1, system_bytes=10**6)
    assert wire(actual) == wire(dict(expected))


def test_projectors_satisfy_the_protocol_and_sliding_window_refuses_recall():
    assert isinstance(SlidingWindowProjector(), LedgerProjector)
    assert isinstance(StablePrefixProjector(), LedgerProjector)
    payload = unfolded(long_run(9), 10)
    with pytest.raises(ValueError, match="not supported by SlidingWindowProjector"):
        SlidingWindowProjector().recall(payload, payload, 1)


# ========================================================================= StablePrefixProjector


def test_no_fold_below_the_threshold_and_no_threshold_means_no_fold():
    records = long_run(9)
    payload = unfolded(records, 10)
    size = len(wire(payload))
    for projector in (StablePrefixProjector(), StablePrefixProjector(threshold_bytes=size)):
        out = project(projector, records, 10)
        assert wire(out) == wire(payload)
        assert projector.folded == {}


def test_crossing_the_threshold_batch_folds_every_eligible_round_once():
    records = long_run(RUN)
    payload = unfolded(records, PLAN)
    before = copy.deepcopy(payload)
    projector = StablePrefixProjector(threshold_bytes=len(wire(payload)) - 1)
    out = projector.project(payload, current_round=PLAN, pinned_ids=PINS)
    assert payload == before                                       # never mutated
    assert sorted(markers(out)) == FOLDABLE
    assert sorted(projector.folded) == FOLDABLE
    for rnd in (1, 2, 3, 4, 5, 6, 10, 11, 12):
        assert full_cards(out, rnd) == full_cards(payload, rnd), rnd
    for rnd, marker in markers(out).items():
        cards = full_cards(payload, rnd)
        assert marker["sha256"] == digest(cards)
        assert marker["folded"] is True
        assert [row["id"] for row in marker["intents"]] == [card["id"] for card in cards]
        assert len(wire(marker)) < len(wire({"x": cards}))
    assert len(wire(out)) < len(wire(payload))
    assert FOLDED_SUMMARY_KEY in out


@pytest.mark.parametrize("unresolved", [REVIEW_OPEN, REVIEW_RESOLVED, BLOCKED, NOT_CLEAN, SKIPPED])
def test_unresolved_cards_keep_their_round(unresolved):
    records = long_run(RUN)
    projector = StablePrefixProjector(threshold_bytes=1)
    out = project(projector, records, PLAN)
    assert sorted(markers(out)) == FOLDABLE
    rnd = int(unresolved[1:].split("_")[0])
    assert rnd not in markers(out)
    assert unresolved in {card.get("id") for card in out["intent_ledger"]}


def test_recent_rounds_and_pinned_ids_are_protected():
    # Without the overlay, only the projector's own protection keeps rounds 10-12.
    payload = {**unfolded(long_run(RUN), PLAN), "active_intent_contexts": []}

    def folded(pinned_ids, **kwargs):
        projector = StablePrefixProjector(threshold_bytes=1, **kwargs)
        return sorted(markers(projector.project(payload, current_round=PLAN,
                                                pinned_ids=pinned_ids)))
    assert folded(()) == [1, 7, 8, 9, 10]                          # 11 and 12 are recent
    assert folded({OPEN_WORK, "s8_2"}) == [7, 9, 10]
    assert folded((), protect_recent_rounds=4) == [1, 7, 8]
    assert folded((), protect_recent_rounds=0) == [1, 7, 8, 9, 10, 11, 12]


def test_rounds_linked_to_open_requirements_stay_full():
    payload = unfolded(long_run(RUN), PLAN)
    for card in payload["intent_ledger"]:
        if card["round"] in (7, 8):
            card["requirement_ids"] = ["U1"] if card["round"] == 7 else ["U1", "U2"]
    payload["requirement_progress"] = {"U1": {"status": "satisfied"}, "U2": {"status": "open"}}
    out = StablePrefixProjector(threshold_bytes=1).project(
        payload, current_round=PLAN, pinned_ids=PINS)
    assert sorted(markers(out)) == [7, 9]
    del payload["requirement_progress"]                            # nothing known closed
    out = StablePrefixProjector(threshold_bytes=1).project(
        payload, current_round=PLAN, pinned_ids=PINS)
    assert sorted(markers(out)) == [9]


def test_cached_markers_stay_byte_identical_and_keep_the_prefix():
    projector = StablePrefixProjector(threshold_bytes=20_000)
    views = []
    for planning in range(8, 16):
        views.append(project(projector, long_run(planning - 1), planning, pinned_ids=()))
    seen: dict[int, bytes] = {}
    for view in views:
        for rnd, marker in markers(view).items():
            seen.setdefault(rnd, wire(marker))
            assert wire(marker) == seen[rnd], rnd
    assert len(seen) >= 3
    # Once round 1 folds, every later view starts with the same bytes up to past its marker.
    first = next(i for i, v in enumerate(views) if 1 in markers(v))
    head = [wire(v) for v in views[first:]]
    marker_end = head[0].index(seen[1]) + len(seen[1])
    for a, b in zip(head, head[1:], strict=False):
        assert len(os.path.commonprefix([a, b])) >= marker_end


def test_sliding_window_rewrites_its_prefix_where_stable_prefix_does_not():
    """The point of the projector: the sliding fold shifts its summary on every round."""
    stable = StablePrefixProjector(threshold_bytes=20_000)
    sliding = SlidingWindowProjector()

    def common(projector):
        views = [wire(project(projector, long_run(p - 1), p, pinned_ids=()))
                 for p in range(12, 16)]
        return sum(len(os.path.commonprefix([a, b])) for a, b in zip(views, views[1:],
                                                                      strict=False))
    assert common(stable) > common(sliding)


def test_changed_cards_or_new_pin_unapply_a_cached_marker_without_rewriting_it():
    records = long_run(RUN)
    projector = StablePrefixProjector(threshold_bytes=1)
    project(projector, records, PLAN)
    cached = copy.deepcopy(projector.folded[7])
    out = project(projector, records, PLAN, pinned_ids={OPEN_WORK, "s7_0"})
    assert 7 not in markers(out) and projector.folded[7] == cached
    payload = unfolded(records, PLAN)
    full_cards(payload, 7)[0]["subject"] = "changed"
    out = projector.project(payload, current_round=PLAN, pinned_ids=PINS)
    assert 7 not in markers(out) and projector.folded[7] == cached
    out = project(projector, records, PLAN)                        # back as it was: reapplied
    assert wire(markers(out)[7]) == wire(cached)


def test_minimal_mode_is_the_sliding_minimal_view_and_leaves_the_cache():
    records = long_run(RUN)
    projector = StablePrefixProjector(threshold_bytes=1)
    project(projector, records, PLAN)
    cache = copy.deepcopy(projector.folded)
    out = project(projector, records, PLAN, minimal=True)
    expected = fold_planner_ledger(unfolded(records, PLAN), planning_round=PLAN,
                                   pinned_intent_ids=PINS, minimal=True)
    assert wire(out) == wire(dict(expected))
    assert projector.folded == cache


def test_projected_ledger_keeps_the_compaction_identities():
    records = long_run(30)
    payload = unfolded(records, 31)
    out = StablePrefixProjector(threshold_bytes=1).project(
        payload, current_round=31, pinned_ids=PINS)
    assert markers(out)
    assert out["intent_ledger_total"] == payload["intent_ledger_total"]
    result = compact_planner_payload(out, target_tokens=2_000, system_tokens=0, tool_tokens=0,
                                     aggressive=True, mode="reactive")
    assert result.payload["intent_ledger_total"] == payload["intent_ledger_total"]


# ================================================================================ recall


def _folded_view():
    full = unfolded(long_run(RUN), PLAN)
    projector = StablePrefixProjector(threshold_bytes=1)
    return projector, full, projector.project(full, current_round=PLAN, pinned_ids=PINS)


def test_recall_restores_the_exact_full_cards():
    projector, full, view = _folded_view()
    out = projector.recall(view, full, 7)
    assert out[RECALLED_KEY] == {"round": 7, "cards": full_cards(full, 7)}
    assert {k: v for k, v in out.items() if k != RECALLED_KEY} == view
    assert RECALLED_KEY not in view


def test_recall_rejects_unknown_round_and_a_second_recall():
    projector, full, view = _folded_view()
    for rnd in (2, 12, 99):                                        # protected, recent, absent
        with pytest.raises(ValueError, match="unknown or repeated"):
            projector.recall(view, full, rnd)
    once = projector.recall(view, full, 7)
    with pytest.raises(ValueError, match="unknown or repeated"):
        projector.recall(once, full, 8)


def test_recall_rejects_a_tampered_digest_or_changed_cards():
    projector, full, view = _folded_view()
    tampered = copy.deepcopy(view)
    markers(tampered)[7]["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="does not match"):
        projector.recall(tampered, full, 7)
    changed = copy.deepcopy(full)
    full_cards(changed, 7)[1]["end"] = "redacted"
    with pytest.raises(ValueError, match="does not match"):
        projector.recall(view, changed, 7)
    missing = {**full, "intent_ledger": [c for c in full["intent_ledger"] if c["round"] != 7]}
    with pytest.raises(ValueError, match="does not match"):
        projector.recall(view, missing, 7)


def test_recall_over_budget_fails_explicitly_and_does_not_spend_the_turn():
    projector, full, view = _folded_view()
    size = len(wire(_folded_view()[0].recall(_folded_view()[2], full, 7)))
    with pytest.raises(ValueError, match="exceeds input budget"):
        projector.recall(view, full, 7, budget_bytes=size - 1)
    with pytest.raises(ValueError, match="exceeds input budget"):
        projector.recall(view, full, 7, budget_bytes=size, system_bytes=1)
    assert projector.recall(view, full, 7, budget_bytes=size)       # failures spent nothing


# ============================================================ review regressions (59ccdb6..5f390be)


def test_cached_markers_cannot_be_corrupted_through_returned_objects():
    projector, full, view = _folded_view()
    cached = wire({str(k): v for k, v in projector.folded.items()})
    projector.folded[7]["intents"].clear()                         # the property is a copy
    marker = markers(view)[7]
    marker["intents"][0]["id"] = "forged"                          # so is the projected marker
    marker["sha256"] = "0" * 64
    assert wire({str(k): v for k, v in projector.folded.items()}) == cached
    again = project(projector, long_run(RUN), PLAN)
    assert markers(again)[7]["intents"][0]["id"] == "s7_0"
    recalled = projector.recall(again, full, 7)
    recalled[RECALLED_KEY]["cards"][0]["subject"] = "changed"      # restored cards are copies
    assert full_cards(full, 7)[0]["subject"] != "changed"


def test_second_recall_from_the_unchained_view_is_rejected_until_the_next_round():
    projector, full, view = _folded_view()
    projector.recall(view, full, 7)
    with pytest.raises(ValueError, match="unknown or repeated"):
        projector.recall(view, full, 8)                            # same original view
    same_round = project(projector, long_run(RUN), PLAN)
    with pytest.raises(ValueError, match="unknown or repeated"):
        projector.recall(same_round, full, 8)                      # re-projected, same turn
    full_next = unfolded(long_run(RUN + 1), PLAN + 1)
    next_view = projector.project(full_next, current_round=PLAN + 1, pinned_ids=PINS)
    assert projector.recall(next_view, full_next, 8)[RECALLED_KEY]["round"] == 8


def test_recall_fails_closed_on_an_unreadable_row_or_a_forged_marker():
    projector, full, view = _folded_view()
    extra = copy.deepcopy(full)
    extra["intent_ledger"].append({"id": "x", "round": 7})        # not a readable card
    with pytest.raises(ValueError, match="unreadable row"):
        projector.recall(view, extra, 7)
    forged = copy.deepcopy(view)                                   # digest kept, summary changed
    markers(forged)[7]["intents"][0]["pass"] = 99
    with pytest.raises(ValueError, match="does not match"):
        projector.recall(forged, full, 7)
    other = StablePrefixProjector(threshold_bytes=1)               # cache disagrees with view
    other._folded[7] = {**projector.folded[7], "count": 0}
    with pytest.raises(ValueError, match="does not match"):
        other.recall(view, full, 7)
    assert StablePrefixProjector().recall(view, full, 7)            # no cache: view verified


def _rollup(lo: int, hi: int, count: int = 1) -> dict[str, Any]:
    return {"rollup": True, "rounds": [lo, hi], "count": count,
            "end_counts": {"completed": count}, "fail": 0, "review": 0, "not_clean": 0,
            "skipped": 0, "redacted": 0}


@pytest.mark.parametrize("span", [[7, 7], [5, 8]])
def test_recall_rejects_a_partial_round_beside_a_native_rollup(span):
    projector, full, view = _folded_view()
    partial = copy.deepcopy(full)
    ledger = partial["intent_ledger"]
    first = next(i for i, card in enumerate(ledger) if card.get("round") == 7)
    ledger[first] = _rollup(*span)                                 # s7_0 now only counted
    with pytest.raises(ValueError, match="covered by a rollup row"):
        projector.recall(view, partial, 7)
    # Paired allow case: a rollup of other rounds leaves round 7 recallable.
    elsewhere = {**full, "intent_ledger": [_rollup(1, 3, 15)] + [
        card for card in full["intent_ledger"] if card["round"] > 3]}
    assert projector.recall(view, elsewhere, 7)[RECALLED_KEY]["cards"] == full_cards(full, 7)


def test_recall_and_project_fail_closed_on_unreadable_rounds_spans():
    projector, full, view = _folded_view()
    for bad in (["7"], [7], [8, 7], "7-7", None):
        broken = {**full, "intent_ledger": [{**_rollup(1, 1), "rounds": bad}]
                  + full["intent_ledger"]}
        with pytest.raises(ValueError, match="unreadable rounds"):
            projector.recall(view, broken, 7)
        out = StablePrefixProjector(threshold_bytes=1).project(
            broken, current_round=PLAN, pinned_ids=PINS)
        assert markers(out) == {}                                  # folds nothing


def test_rollup_row_without_rounds_fails_recall_and_folds_nothing():
    projector, full, view = _folded_view()
    row = {key: value for key, value in _rollup(7, 7).items() if key != "rounds"}
    partial = copy.deepcopy(full)
    ledger = partial["intent_ledger"]
    ledger[next(i for i, card in enumerate(ledger) if card.get("round") == 7)] = row
    with pytest.raises(ValueError, match="unreadable rounds"):
        projector.recall(view, partial, 7)
    out = StablePrefixProjector(threshold_bytes=1).project(
        partial, current_round=PLAN, pinned_ids=PINS)
    assert markers(out) == {}
    assert projector.recall(view, full, 7)                         # paired allow case


@pytest.mark.parametrize("span", [[7, 7], [5, 8]])
def test_project_does_not_fold_a_round_a_native_rollup_covers(span):
    payload = unfolded(long_run(RUN), PLAN)
    payload["intent_ledger"] = [_rollup(*span)] + payload["intent_ledger"]
    out = StablePrefixProjector(threshold_bytes=1).project(
        payload, current_round=PLAN, pinned_ids=PINS)
    assert sorted(markers(out)) == [r for r in FOLDABLE if not span[0] <= r <= span[1]]


def test_conflicting_requirement_progress_rows_keep_the_requirement_open():
    payload = unfolded(long_run(RUN), PLAN)
    for card in full_cards(payload, 7):
        card["requirement_ids"] = ["U1"]
    payload["requirement_progress"] = [{"id": "U1", "status": "satisfied"}]
    out = StablePrefixProjector(threshold_bytes=1).project(
        payload, current_round=PLAN, pinned_ids=PINS)
    assert 7 in markers(out)
    payload["requirement_progress"].append({"id": "U1", "status": "open"})
    out = StablePrefixProjector(threshold_bytes=1).project(
        payload, current_round=PLAN, pinned_ids=PINS)
    assert 7 not in markers(out)


@pytest.mark.parametrize("projector", [StablePrefixProjector(), SlidingWindowProjector()])
def test_negative_byte_counts_are_rejected(projector):
    payload = unfolded(long_run(RUN), PLAN)
    with pytest.raises(ValueError, match="system_bytes"):
        projector.project(payload, current_round=PLAN, system_bytes=-1)
    for bad in (-1, 0):
        with pytest.raises(ValueError, match="threshold_bytes"):
            projector.project(payload, current_round=PLAN, threshold_bytes=bad)
    with pytest.raises(ValueError, match="threshold_bytes"):
        StablePrefixProjector(threshold_bytes=-5)
    if isinstance(projector, StablePrefixProjector):
        projector, full, view = _folded_view()
        with pytest.raises(ValueError, match="budget_bytes"):
            projector.recall(view, full, 7, budget_bytes=-1)
        with pytest.raises(ValueError, match="system_bytes"):
            projector.recall(view, full, 7, system_bytes=-1)


def _single_card_payload(pad: int) -> dict[str, Any]:
    card = {"id": "c1", "round": 1, "profile": "general", "subject": "/a", "end": "completed",
            "clean": True, "vis": "shareable", "skip": "", "outcomes": [], "pad": "x" * pad}
    return {"intent_ledger": [card], "intent_ledger_total": 1}


def test_a_marker_must_be_smaller_than_the_cards_it_replaces_on_the_wire():
    """A one-card round whose card takes exactly the marker's bytes stays a card; the list
    brackets of the old comparison made such a round fold."""
    def fold(pad):
        projector = StablePrefixProjector(threshold_bytes=1)
        return markers(projector.project(_single_card_payload(pad), current_round=10))
    marker_bytes = len(wire(fold(4_000)[1]))                       # the pad is not in the marker
    base = len(wire(_single_card_payload(0)["intent_ledger"][0]))
    assert base < marker_bytes
    equal = marker_bytes - base
    assert fold(equal) == {}                                       # card bytes == marker bytes
    assert len(wire(fold(equal + 1)[1])) == marker_bytes           # one byte more: folds


# ============================================================================ Planner wiring


def _run(model: RoundPlanner, projector=None):
    kwargs = {} if projector is None else {"ledger_projector": projector}
    planner = Planner(model, _registry(), snapshot=load_snapshot(), **kwargs)
    engine = ExplorationEngine(
        planner, ScriptWorker(), lineage_host=fx.FakeLineageHost(),
        document_reader=lambda _id, _digest: "doc text", assurance_policy=AssurancePolicy(),
    )
    spec = ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(
            max_rounds=max(model.rounds) + 1, max_total_steps=400, max_total_intents=200,
            max_total_tool_calls=400, max_intents_per_round=8, max_run_seconds=None,
            context_mode=LINEAGE, max_consecutive_planner_errors=0,
        ),
    )
    engine.run(spec, run_id=fx.RUN_ID, on_event=lambda _event: None)
    return model


def test_planner_default_and_explicit_sliding_window_send_the_same_bytes():
    default = _run(RoundPlanner(_fill(9)))
    explicit = _run(RoundPlanner(_fill(9)), SlidingWindowProjector())
    assert default.payloads.keys() == explicit.payloads.keys()
    for rnd in default.payloads:
        assert wire(default.payloads[rnd]) == wire(explicit.payloads[rnd]), rnd


def test_planner_with_stable_prefix_projector_sends_markers():
    default = _run(RoundPlanner(_fill(9)))
    stable = _run(RoundPlanner(_fill(9)), StablePrefixProjector(threshold_bytes=1))
    payload = stable.payloads[9]                       # rounds 1-8 ran; 7 and 8 are recent
    folded = markers(payload)
    assert folded and {7, 8}.isdisjoint(folded)
    assert [row["id"] for rnd in sorted(folded) for row in folded[rnd]["intents"]] == [
        f"fill{rnd}" for rnd in sorted(folded)]
    assert payload["intent_ledger_total"] == default.payloads[9]["intent_ledger_total"] == 8
    assert "folded_round" not in json.dumps(default.payloads[9])
    # A marker sent in an earlier round reaches the later round byte for byte.
    for rnd in range(2, 10):
        earlier = markers(stable.payloads[rnd - 1])
        for key, marker in markers(stable.payloads[rnd]).items():
            if key in earlier:
                assert wire(marker) == wire(earlier[key])


@pytest.mark.parametrize("projector_type", [SlidingWindowProjector, StablePrefixProjector])
def test_minimal_retry_keeps_nested_call_ids_through_compaction(projector_type):
    payload = unfolded(long_run(3), 4)
    refs = [{"call_id": "a"}, {"call_id": "b"}]
    many = [f"r{i}-" + "x" * 96 for i in range(30)]
    payload["findings"] = [
        {"verdict": "FAIL", "evidence": refs},
        {"verdict": "FAIL", "evidence": refs, "call_ids": ["explicit"]},
        {"verdict": "FAIL", "evidence": [{}]},
        {"verdict": "FAIL", "evidence": [{"call_id": x} for x in many],
         "evidence_omitted_count": 3},
        {"verdict": "FAIL", "evidence": refs * 2},
    ]
    original = wire(payload)
    projector = projector_type()
    normal = projector.project(payload, current_round=4)
    assert wire(normal) == original
    minimal = projector.project(payload, current_round=4, minimal=True)
    assert wire(payload) == original
    assert [row.get("call_ids") for row in minimal["findings"]] == [
        ["a", "b"], ["explicit"], None, many, ["a", "b", "a", "b"],
    ]
    for _ in range(2):
        minimal = compact_planner_payload(minimal, target_tokens=1).payload
        rows = minimal["findings"]
        assert rows[0] == {"verdict": "FAIL", "call_ids": ["a", "b"]}
        assert rows[3]["call_ids"] == many[:10]
        assert rows[3]["evidence_omitted_count"] == 23


def test_stable_prefix_projector_fold_final_reviews_shrinks_floor_and_preserves_pins():
    payload = unfolded(long_run(6), 7)
    # Mark round 1 and round 2 cards as clean REVIEW outcomes; pin round 2 via retry_requests.
    for row in payload["intent_ledger"]:
        if row.get("round") in (1, 2):
            row["outcomes"] = [["check_x", "REVIEW"]]
            row["clean"] = True
            row["vis"] = "shareable"
            row["skip"] = ""
            row["blockers"] = []
    pinned_id = next(r["id"] for r in payload["intent_ledger"] if r.get("round") == 2)
    # Default projector keeps both REVIEW rounds unfolded.
    default_proj = StablePrefixProjector(threshold_bytes=1)
    default_out = default_proj.project(payload, current_round=7, pinned_ids=(pinned_id,))
    assert 1 not in markers(default_out) and 2 not in markers(default_out)
    # With fold_final_reviews=True, unpinned round 1 folds while pinned round 2 stays open.
    opt_proj = StablePrefixProjector(threshold_bytes=1, fold_final_reviews=True)
    opt_out = opt_proj.project(payload, current_round=7, pinned_ids=(pinned_id,))
    folded = markers(opt_out)
    assert 1 in folded and 2 not in folded
    assert folded[1]["review"] == sum(
        1 for r in payload["intent_ledger"] if r.get("round") == 1
    )
    # Folded final-REVIEW round can still be recalled and verified against its digest.
    recalled = opt_proj.recall(opt_out, payload, 1)
    assert recalled["recalled_round"]["round"] == 1


def test_stable_prefix_projector_fold_history_sections_bounds_floor_and_keeps_prefix():
    from base_harness.context_compaction import _compact_finding
    from base_harness.core_compat_wiring import ledger_projector_for
    from base_harness.types import ObjectiveSpec

    payload = unfolded(long_run(6), 7)
    r1_ids = [r["id"] for r in payload["intent_ledger"] if r.get("round") == 1]
    r5_ids = [r["id"] for r in payload["intent_ledger"] if r.get("round") == 5]
    assert r1_ids and r5_ids
    # Populate verbose findings (PASS/REVIEW + FAIL + recent + unattributed),
    # verbose prior_decisions, and 80 discovered_assets.
    payload["findings"] = [
        {
            "check": f"check_{i}",
            "verdict": "PASS" if i % 2 == 0 else "REVIEW",
            "title": f"Long finding title number {i} " + ("x" * 180),
            "target": f"https://example.test/api/item/{i}",
            "intent_id": r1_ids[0],
            "call_ids": [f"call_{i}"],
        }
        for i in range(6)
    ] + [
        {
            "check": "sqli_critical",
            "verdict": "FAIL",
            "title": "Confirmed FAIL must never fold",
            "target": "https://example.test/api/login",
            "intent_id": r1_ids[0],
        },
        {
            "check": "recent_check",
            "verdict": "PASS",
            "title": "Recent round finding stays live",
            "target": "https://example.test/api/recent",
            "intent_id": r5_ids[0],
        },
        {
            "check": "unowned_check",
            "verdict": "PASS",
            "title": "Unattributed finding stays live",
            "target": "https://example.test/api/unowned",
        },
    ]
    payload["prior_decisions"] = [
        {
            "round_index": rnd,
            "action": "continue",
            "summary": f"Round {rnd} detailed planning rationale " + ("y" * 260),
            "intent_ids": [r["id"] for r in payload["intent_ledger"] if r.get("round") == rnd],
        }
        for rnd in range(1, 7)
    ]
    payload["discovered_assets"] = [f"https://example.test/api/v1/resource/{i}" for i in range(80)]

    # Default projector (fold_history_sections=False) leaves history sections untouched.
    default_proj = StablePrefixProjector(threshold_bytes=1)
    default_out = default_proj.project(payload, current_round=7)
    assert len(default_out["findings"]) == len(payload["findings"])
    assert all("folded_findings_round" not in f for f in default_out["findings"])
    assert all("folded_decision_round" not in d for d in default_out["prior_decisions"])
    assert default_out["discovered_assets"] == payload["discovered_assets"]

    # Opt-in projector folds settled findings, prior_decisions, and asset prefix.
    proj = StablePrefixProjector(
        threshold_bytes=1, fold_final_reviews=True, fold_history_sections=True,
    )
    out = proj.project(payload, current_round=7)
    assert len(json.dumps(out)) < len(json.dumps(default_out))

    # Round 1 non-FAIL findings collapsed into 1 immutable marker; FAIL + recent + unowned remain.
    f_markers = [f for f in out["findings"] if "folded_findings_round" in f]
    assert len(f_markers) == 1
    assert f_markers[0]["folded_findings_round"] == 1
    assert f_markers[0]["count"] == 6
    assert f_markers[0]["verdicts"] == {"PASS": 3, "REVIEW": 3}
    assert any(
        f.get("verdict") == "FAIL" and f.get("check") == "sqli_critical"
        for f in out["findings"]
    )
    assert any(f.get("check") == "recent_check" for f in out["findings"])
    assert any(f.get("check") == "unowned_check" for f in out["findings"])
    # Reactive compaction preserves folded_findings_round markers intact.
    assert _compact_finding(f_markers[0], recent=False) == f_markers[0]

    # Round 1 decision collapsed while preserving round_index, action, and intent_ids.
    d_r1 = next(d for d in out["prior_decisions"] if d.get("round_index") == 1)
    assert d_r1["folded_decision_round"] == 1
    assert d_r1["intent_ids"] == r1_ids
    assert "summary" not in d_r1
    # Recent round 5 decision stays full.
    d_r5 = next(d for d in out["prior_decisions"] if d.get("round_index") == 5)
    assert "folded_decision_round" not in d_r5 and "summary" in d_r5

    # Discovered assets: first 32 frozen into 1 batch marker, newest 48 stay live.
    assert isinstance(out["discovered_assets"][0], dict)
    assert out["discovered_assets"][0]["folded_assets_batch"] == 0
    assert out["discovered_assets"][0]["count"] == 32
    assert out["discovered_assets"][1:] == payload["discovered_assets"][32:]

    # Prefix stability: appending an asset below threshold keeps all markers identical.
    next_payload = copy.deepcopy(payload)
    next_payload["discovered_assets"].append("https://example.test/api/v1/resource/80")
    out2 = proj.project(next_payload, current_round=7, threshold_bytes=10_000_000)
    assert out2["findings"][0] == out["findings"][0]
    assert out2["prior_decisions"][0] == out["prior_decisions"][0]
    assert out2["discovered_assets"][0] == out["discovered_assets"][0]
    assert out2["discovered_assets"][-1] == "https://example.test/api/v1/resource/80"

    # Fail-closed: mutating a folded finding invalidates the marker instead of serving stale data.
    mutated = copy.deepcopy(payload)
    mutated["findings"][0]["title"] = "changed title"
    out_mut = proj.project(mutated, current_round=7, threshold_bytes=10_000_000)
    assert all("folded_findings_round" not in f for f in out_mut["findings"])

    # Wiring check: core_compat=True + stable_prefix enables fold_history_sections.
    spec_on = ObjectiveSpec(
        objective="g", ledger_projection="stable_prefix", core_compat=True,
    )
    spec_off = ObjectiveSpec(
        objective="g", ledger_projection="stable_prefix", core_compat=False,
    )
    assert getattr(ledger_projector_for(spec_on), "fold_history_sections", False) is True
    assert getattr(ledger_projector_for(spec_off), "fold_history_sections", True) is False


def _overview_payload(count=40):
    return {
        "run_id": "실행🌐",
        "intent_ledger": [
            {"id": f"작업🚀{i:02d}", "subject": "긴 제목📖", "round": 1}
            for i in range(count)
        ],
    }


@pytest.mark.parametrize("budget", [16, 64, 256, 512, 1024, 2048, 8192, 16000])
def test_overview_budget_covers_final_utf8_including_wrapper(budget):
    payload = _overview_payload()
    overview = build_planner_overview(payload, max_bytes=budget)
    if budget <= 256:
        # Even the first page cannot fit. PageTooSmall must not escape to the planner.
        assert overview is None
        return
    assert overview["max_bytes"] == budget
    assert len(wire(overview)) <= budget
    keys = [row["key"] for row in overview["rows"]]
    assert keys and keys == [item["id"] for item in payload["intent_ledger"][:len(keys)]]
    assert overview["truncated"] is (budget < 16000)
    assert (len(keys) < 40) == overview["truncated"]


def test_overview_one_row_exact_wire_boundary():
    payload = _overview_payload(1)
    # Three digits in max_bytes on both sides of the boundary.
    full = build_planner_overview(payload, max_bytes=999)
    boundary = len(wire(full))
    assert 100 < boundary < 999
    assert build_planner_overview(payload, max_bytes=boundary - 1) is None
    exact = build_planner_overview(payload, max_bytes=boundary)
    assert len(wire(exact)) == boundary and exact["truncated"] is False


@pytest.mark.parametrize("remaining", [0, 32, 128, 512, 1024, 16_000])
def test_overview_shares_threshold_with_system_and_payload(remaining):
    payload = _overview_payload()
    system = len("시스템 문맥🧭".encode()) * 70
    threshold = system + len(wire(payload)) + remaining
    projector = StablePrefixProjector(
        attach_lineage_overview=True, overview_max_bytes=16_000, threshold_bytes=threshold,
    )
    out = projector.project(payload, current_round=2, system_bytes=system)
    assert system + len(wire(out)) <= threshold
    if remaining <= 128:
        assert wire(out) == wire(payload)
    else:
        overview = out["lineage_working_overview"]
        assert overview["rows"] and overview["truncated"] is (remaining < 16_000)
        assert len(wire(overview)) <= overview["max_bytes"] <= remaining


def _history(planning):
    payload = unfolded(long_run(planning - 1), planning)
    payload["findings"] = [
        {"intent_id": f"s{rnd}_0", "verdict": "PASS", "check": f"item-{i}",
         "title": "긴 제목📚" * 45}
        for rnd in range(1, planning) for i in range(8)
    ]
    payload["prior_decisions"] = [
        {"round_index": rnd, "intent_ids": [c["id"] for c in full_cards(payload, rnd)],
         "action": "continue", "summary": "요약🔎" * 80}
        for rnd in range(1, planning)
    ]
    payload["discovered_assets"] = [
        f"https://example.test/긴-경로/{i}" for i in range(73 + planning)
    ]
    return payload


def test_all_four_section_prefixes_survive_rounds_between_folds_and_recall():
    projector = StablePrefixProjector(fold_history_sections=True, attach_lineage_overview=True)
    sections = ("intent_ledger", "findings", "prior_decisions", "discovered_assets")
    previous = {}
    for planning in range(5, 10):
        payload = _history(planning)
        original = wire(payload)
        # Only turn 7 crosses the limit. The savings also leave room for an overview.
        limit = len(original) - 1 if planning == 7 else 1_000_000
        out = projector.project(payload, current_round=planning, threshold_bytes=limit)
        assert wire(payload) == original
        assert len(wire(out)) <= limit
        assert out["lineage_working_overview"]["counts"]["current"] == 5 * (planning - 1)
        for section in sections:
            if previous and planning != 7:
                prefix = previous[section]
                assert wire(out[section][:len(prefix)]) == wire(prefix), (section, planning)
            if planning < 7:
                assert wire(out[section]) == wire(payload[section])
        if planning >= 7:
            assert out["intent_ledger"][0]["folded_round"] == 1
            assert out["findings"][0]["folded_findings_round"] == 1
            assert out["prior_decisions"][0]["folded_decision_round"] == 1
            assert out["discovered_assets"][0]["range"] == [0, 32]
            recalled = projector.recall(out, payload, 1)
            assert wire(recalled[RECALLED_KEY]["cards"]) == wire(full_cards(payload, 1))
            assert wire({k: v for k, v in recalled.items() if k != RECALLED_KEY}) == wire(out)
        previous = out


@pytest.mark.parametrize("section,field", [
    ("intent_ledger", "subject"), ("findings", "title"),
    ("prior_decisions", "summary"), ("discovered_assets", None),
])
def test_changed_history_invalidates_cached_marker_until_original_returns(section, field):
    payload = _history(7)
    projector = StablePrefixProjector(fold_history_sections=True, threshold_bytes=1)
    first = projector.project(payload, current_round=7)
    assert wire(first[section][0]) != wire(payload[section][0])
    changed = copy.deepcopy(payload)
    if field is None:
        changed[section][0] = "edited"
    else:
        changed[section][0][field] = "edited"
    after = projector.project(changed, current_round=8, threshold_bytes=1_000_000)
    assert wire(after[section]) == wire(changed[section])
    if section == "intent_ledger":
        for dependent in ("findings", "prior_decisions"):
            assert wire(after[dependent]) == wire(changed[dependent])
    restored = projector.project(payload, current_round=9, threshold_bytes=1_000_000)
    assert wire(restored[section]) == wire(first[section])


@pytest.mark.parametrize("verdict,source", [
    ("FAIL", "s1_0"), ("PASS", "s1_1"), ("PASS", "s5_0"), ("PASS", "unknown"),
])
def test_fail_or_conflicting_owner_stays_live_beside_foldable_findings(verdict, source):
    payload = _history(7)
    guarded = dict(payload["findings"][0], verdict=verdict, source_intent_id=source)
    payload["findings"][0]["source_intent_id"] = "s1_0"  # agreeing owners still fold
    payload["findings"].insert(1, guarded)
    projector = StablePrefixProjector(fold_history_sections=True, threshold_bytes=1)
    out = projector.project(payload, current_round=7)
    marker, live = out["findings"][:2]
    assert marker["folded_findings_round"] == 1 and marker["count"] == 8
    assert wire(live) == wire(guarded)


def test_compaction_counts_original_items_when_dropping_real_markers():
    payload = _history(7)
    projector = StablePrefixProjector(fold_history_sections=True, threshold_bytes=1)
    out = projector.project(payload, current_round=7)
    assert out["discovered_assets"][0]["count"] == 32
    assert out["findings"][0]["count"] == 8
    # 80 assets and 48 non-FAIL findings, with some omissions from an earlier pass.
    out.update(discovered_assets_omitted_count=3, findings_omitted_count=2)
    direct = copy.deepcopy(out)
    assert _cap_tail(direct, "discovered_assets", "discovered_assets_omitted_count", 12) == 68
    assert direct["discovered_assets_omitted_count"] == 71
    assert _hard_bound(direct) == 28
    assert direct["findings_omitted_count"] == 30
    assert sum(g["count"] for g in direct["findings_omitted_summary"]) == 28
    assert _hard_bound(direct) == 0

    compacted = compact_planner_payload(out, target_tokens=1)
    assert compacted.strategy == "hard_bound"
    final = compacted.payload
    assert final["discovered_assets"] == payload["discovered_assets"][-12:]
    assert final["discovered_assets_omitted_count"] == 71
    assert len(final["findings"]) == 20
    assert final["findings_omitted_count"] == 30
    assert sum(g["count"] for g in final["findings_omitted_summary"]) == 28
