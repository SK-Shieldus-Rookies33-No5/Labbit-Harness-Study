"""Slice C contract tests: the intent-lineage compaction ladder (RFC v6 section 7, C-1..C-6).

The expected bytes come from the Wave 1 wire fixtures (tests/fixtures/intent_lineage/wire), which
slice C must reproduce; legacy behaviour is compared against the baseline module recorded at
`298520b`. Nothing here imports slice B (planner/lineage_payload.py): the lineage segment is
spliced into the recorded legacy payloads by this file, following section 6.1.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import lineage_wire_reference as ref
import pytest

from base_harness import context_compaction as cc
from base_harness.context_compaction import (
    PayloadCompactionResult,
    compact_finalize_payload,
    compact_planner_payload,
)

WIRE = Path(__file__).parent / "fixtures" / "intent_lineage" / "wire"
REPO = Path(__file__).resolve().parents[1]
BASELINE = "298520b"
PLANNING_ROUND = 11  # the "for_round" of every compaction fixture

SEGMENT_KEYS = (
    "intent_lineage_guidance",
    "intent_ledger_schema",
    "intent_ledger",
    "intent_ledger_total",
    "lineage_unresolved",
    "pinned_facts",
    "active_intent_contexts",
    "active_intent_contexts_total",
    "active_intent_contexts_omitted",
)
TOTAL_KEYS = ("intent_ledger_total", "active_intent_contexts_total")
FACT_TOTALS = ("test_matrix_total", "blockers_total", "accounts_total")
# Section 7.1 in ladder order (non-aggressive runs skip aggressive_trim).
LADDER = (
    "lineage_overlay_trim",
    "aggressive_trim",
    "history_digest_k24",
    "turn_rollup",
    "lineage_overlay_window",
    "lineage_registry_tail",
    "history_digest_k12",
    "history_digest_k6",
    "history_digest_k0",
    "lineage_ledger_rollup",
    "hard_bound",
)
LINEAGE_STEPS = (
    "lineage_overlay_trim",
    "lineage_overlay_window",
    "lineage_registry_tail",
    "lineage_ledger_rollup",
    "hard_bound",
)
# The fixture each accepted strategy must leave in the lineage keys: existing steps act on
# legacy keys only, so they carry the previous lineage step's bytes forward.
EXPECTED_AFTER = {
    "lineage_overlay_trim": "decide_compacted_step1",
    "history_digest_k24": "decide_compacted_step1",
    "turn_rollup": "decide_compacted_step1",
    "lineage_overlay_window": "decide_compacted_step5",
    "lineage_registry_tail": "decide_compacted_step6",
    "history_digest_k12": "decide_compacted_step6",
    "history_digest_k6": "decide_compacted_step6",
    "history_digest_k0": "decide_compacted_step6",
    "lineage_ledger_rollup": "decide_compacted_step8",
    "hard_bound": "decide_compacted_step9",
}


# --------------------------------------------------------------------------- fixtures and helpers


def fixture(name: str) -> dict[str, Any]:
    return json.loads((WIRE / f"{name}.json").read_text())


def segment(name: str) -> dict[str, Any]:
    return json.loads(fixture(name)["segment"])


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def splice(legacy_user: str, lineage_segment: dict[str, Any]) -> dict[str, Any]:
    """Section 6.1: the segment replaces prior_summaries at its position; executed_intent_ids
    and prior_summaries_guidance are deleted; every other key keeps its value and position."""
    out: dict[str, Any] = {}
    for key, value in json.loads(legacy_user).items():
        if key == "prior_summaries":
            out.update(copy.deepcopy(lineage_segment))
        elif key not in ("executed_intent_ids", "prior_summaries_guidance"):
            out[key] = value
    return out


def decide_payload(lineage_segment: dict[str, Any], planning_round: int = PLANNING_ROUND):
    payload = splice(fixture("legacy_decide_round6")["user"], lineage_segment)
    payload["round_index"] = planning_round
    return payload


def finalize_payload(lineage_segment: dict[str, Any]) -> dict[str, Any]:
    return splice(fixture("legacy_finalize_round6")["user"], lineage_segment)


def lineage_of(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: payload[key] for key in SEGMENT_KEYS if key in payload}


def lineage_bytes(payload: dict[str, Any]) -> str:
    return dumps(lineage_of(payload))


def finalize_input_segment() -> dict[str, Any]:
    """The finalize segment of the compaction records: the decide segment without the four
    accounts keys (section 6.4); asserted against finalize_compacted below."""
    seg = segment("decide_compaction_input")
    for key in ("accounts_available", "accounts", "accounts_total", "accounts_omitted_count"):
        del seg["pinned_facts"][key]
    return seg


Compactor = Callable[..., PayloadCompactionResult]


def walk(
    payload: dict[str, Any], compactor: Compactor = compact_planner_payload, **kwargs: Any
) -> list[PayloadCompactionResult]:
    """Every accepted step of the ladder, in order: each budget is one token below the previous
    result, so the deterministic ladder runs one step further each time until nothing fits."""
    start = compactor(payload, target_tokens=None, **kwargs)
    results = []
    target = start.after_tokens_est - 1
    while True:
        result = compactor(payload, target_tokens=target, **kwargs)
        if not result.fits_budget:
            if not results or result.serialized != results[-1].serialized:
                results.append(result)  # the floor itself does not fit any budget given
            return results
        results.append(result)
        target = result.after_tokens_est - 1


def floor(payload: dict[str, Any], compactor: Compactor = compact_planner_payload, **kwargs):
    return compactor(payload, target_tokens=1, **kwargs)


# --------------------------------------------------------------------------- synthetic segments


def synthetic_segment(
    n: int,
    *,
    matrix_rows: int = 150,
    blocker_rows: int = 40,
    distinct_ends: int = 0,
    mandatory_only: bool = False,
) -> tuple[dict[str, Any], int]:
    """An n-intent segment built from the fixture's own row shapes, with every identity of
    section 6.2 holding. Returns (segment, planning_round)."""
    base = segment("decide_compaction_input")
    templates = base["intent_ledger"]
    cards = []
    for i in range(n):
        card = copy.deepcopy(templates[i % len(templates)])
        card["id"] = f"x{i}"
        card["round"] = i // 6 + 1
        card["worker"] = f"w-{i}"
        if distinct_ends:
            card["end"] = f"end_{i % distinct_ends:02d}"
        cards.append(card)
    last = (n - 1) // 6 + 1
    planning = last + 1
    shapes = (  # (active_by, round): ranks 1, 2, 3, 4, 5 in turn
        (["o4"], 1),
        (["o3"], max(1, last - 2)),
        (["o1"], last),
        (["o1"], max(1, last - 2)),
        (["o2"], max(1, last - 5)),
    )
    overlay = []
    for i in range(16):
        item = copy.deepcopy(base["active_intent_contexts"][i])
        active_by, rnd = shapes[i % len(shapes)]
        item.update(id=f"ov{i}", worker=f"w-ov{i}", active_by=active_by, round=rnd)
        overlay.append(item)
    # Overlay is emitted in ledger order (round, then position).
    overlay.sort(key=lambda item: item["round"])
    matrix = []
    template_row = base["pinned_facts"]["test_matrix"][0]
    verdicts = ("FAIL",) if mandatory_only else ("FAIL", "REVIEW", "PASS")
    profiles = ("general", "pentest_oracle", "xss_proof")
    for i in range(matrix_rows):
        row = dict(template_row)
        row.update(
            subject=f"https://bank.example/api/m{i:04d}",
            check=f"k{i:04d}",
            profile=profiles[i % 3],
            verdict=verdicts[i % len(verdicts)],
            intent_id=f"x{i % n}",
            round=1 + (i % last),
        )
        matrix.append(row)
    matrix.sort(key=cc._matrix_rank)
    blockers = []
    template_blocker = base["pinned_facts"]["blockers"][0]
    for i in range(blocker_rows):
        row = copy.deepcopy(template_blocker)
        if mandatory_only:
            row.update({"class": "permission_denied", "code": "permission_denied"})
            row["retry"] = "narrower request only"
        row.update(scope=f"https://bank.example/api/b{i:03d}", last_round=last - i % last)
        blockers.append(row)
    accounts = [
        {
            "origin": f"https://a{i:02d}.bank.example",
            "account": f"user{i:02d}",
            "state": "lease_fresh",
        }
        for i in range(32)
    ]
    seg = copy.deepcopy(base)
    seg["intent_ledger"] = cards
    seg["intent_ledger_total"] = n
    seg["lineage_unresolved"] = {
        "incomplete_intent_count": n // 5,
        "open_required_work": [[f"work_{i:02d}", 3] for i in range(32)],
        "open_required_work_total": 40,
        "open_required_work_omitted": 8,
    }
    facts = seg["pinned_facts"]
    facts.update(
        accounts=accounts,
        accounts_total=33,
        accounts_omitted_count=1,
        test_matrix=matrix,
        test_matrix_total=matrix_rows,
        test_matrix_omitted_count=0,
        blockers=blockers,
        blockers_total=blocker_rows,
        blockers_omitted_count=0,
    )
    seg["active_intent_contexts"] = overlay
    seg["active_intent_contexts_total"] = 16 + 7
    seg["active_intent_contexts_omitted"] = {
        "o4": 0,
        "o3": 1,
        "o1_latest": 0,
        "o1_older": 3,
        "o2": 3,
        "detail_trimmed": 0,
    }
    ref.check_identities(seg)
    return seg, planning


def check_conservation(original: dict[str, Any], compacted: dict[str, Any]) -> None:
    """Section 6.2 identities hold and every total is byte-equal to the uncompacted payload's."""
    ref.check_identities(lineage_of(compacted))
    for key in TOTAL_KEYS:
        assert dumps(compacted[key]) == dumps(original[key])
    for key in FACT_TOTALS:
        if key in original["pinned_facts"]:
            assert compacted["pinned_facts"][key] == original["pinned_facts"][key]
    for key in ("lineage_unresolved",):
        assert dumps(compacted[key]) == dumps(original[key])
    for key in ("accounts_available", "accounts", "accounts_omitted_count"):
        if key in original["pinned_facts"]:
            assert dumps(compacted["pinned_facts"][key]) == dumps(original["pinned_facts"][key])


def folds(payload: dict[str, Any]) -> dict[tuple[str, str], int]:
    return {
        (row["verdict"], row["profile"]): row["count"]
        for row in payload["pinned_facts"]["test_matrix"]
        if row.get("fold")
    }


def check_only_grows(before: dict[str, Any], after: dict[str, Any]) -> None:
    facts_b, facts_a = before["pinned_facts"], after["pinned_facts"]
    assert facts_a["test_matrix_omitted_count"] >= facts_b["test_matrix_omitted_count"]
    assert facts_a["blockers_omitted_count"] >= facts_b["blockers_omitted_count"]
    folded_after = folds(after)
    for key, count in folds(before).items():
        # a fold row only grows, or leaves whole into the omitted count
        assert key not in folded_after or folded_after[key] >= count
    for key, count in before["active_intent_contexts_omitted"].items():
        assert after["active_intent_contexts_omitted"][key] >= count
    rolled_b = sum(i["count"] for i in before["intent_ledger"] if i.get("rollup"))
    rolled_a = sum(i["count"] for i in after["intent_ledger"] if i.get("rollup"))
    assert rolled_a >= rolled_b


# =========================================================================== C-1 legacy (I1)


def _load_source(source: str, name: str) -> Any:
    spec = importlib.util.spec_from_loader(name, loader=None)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        exec(compile(source, name, "exec"), module.__dict__)
    except Exception:
        del sys.modules[name]
        raise
    return module


@pytest.fixture(scope="module")
def baseline() -> Iterator[tuple[Any, Any]]:
    """(baseline, current), both compiled from source in this process.

    The legacy digest iterates a set (`_ACTIVITY_METADATA | {...}`), so its key order depends on
    the hash seed both at run time and when a .pyc constant was compiled. Compiling both
    sources here gives them the same set layout, so the comparison is byte for byte; the
    imported module is additionally compared by value below.
    """
    try:
        old_source = subprocess.run(
            ["git", "show", f"{BASELINE}:src/base_harness/context_compaction.py"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip(f"baseline {BASELINE} is not available in this checkout")
    new_source = Path(cc.__file__).read_text()
    modules = (
        _load_source(old_source, "_baseline_context_compaction_298520b"),
        _load_source(new_source, "_current_context_compaction_source"),
    )
    yield modules
    for module in modules:
        sys.modules.pop(module.__name__, None)


def _legacy_payloads() -> list[tuple[str, dict[str, Any], str]]:
    cases = []
    for name in ("legacy_decide_empty", "legacy_decide_round2", "legacy_decide_round6"):
        cases.append((name, json.loads(fixture(name)["user"]), "planner"))
    for name in ("legacy_finalize_empty", "legacy_finalize_round6"):
        cases.append((name, json.loads(fixture(name)["user"]), "finalize"))
    # A long legacy run: the round-6 history repeated, so every existing step has work to do.
    long_run = json.loads(fixture("legacy_decide_round6")["user"])
    summaries = long_run["prior_summaries"]
    long_run["prior_summaries"] = [
        {**copy.deepcopy(entry), "round_index": k + 1, "intent_id": f"{entry.get('intent_id')}_{k}"}
        for k in range(30)
        for entry in summaries
    ]
    long_run["prior_decisions"] = long_run["prior_decisions"] * 10
    cases.append(("legacy_decide_long", long_run, "planner"))
    return cases


def _result_fields(result: Any) -> tuple[Any, ...]:
    return (
        result.serialized,
        result.compacted,
        result.mode,
        result.strategy,
        result.before_chars,
        result.after_chars,
        result.before_tokens_est,
        result.after_tokens_est,
        result.omitted_items,
        result.fits_budget,
    )


@pytest.mark.parametrize("case", _legacy_payloads(), ids=lambda case: case[0])
def test_c1_non_lineage_payloads_compact_exactly_as_baseline(baseline, case) -> None:
    name, payload, kind = case
    assert "intent_ledger" not in payload
    entry = "compact_planner_payload" if kind == "planner" else "compact_finalize_payload"
    old_module, new_module = baseline
    old, current = getattr(old_module, entry), getattr(new_module, entry)
    imported = getattr(cc, entry)
    full = current(payload, target_tokens=None).after_tokens_est
    fixed = {1, full // 8, full // 4, full // 2, full - 1, full, full + 1} - {0}
    seen = set()
    for aggressive in (False, True):
        # every step boundary of the ladder, plus fixed points around and below the payload
        walked = {r.after_tokens_est - 1 for r in walk(payload, current, aggressive=aggressive)}
        budgets = [None, *sorted(fixed | walked - {0})]
        for mode in ("proactive", "reactive"):
            for budget in budgets:
                kwargs = dict(target_tokens=budget, aggressive=aggressive, mode=mode)
                new_result = current(copy.deepcopy(payload), **kwargs)
                old_result = old(copy.deepcopy(payload), **kwargs)
                assert _result_fields(new_result) == _result_fields(old_result), (name, kwargs)
                live = imported(copy.deepcopy(payload), **kwargs)
                assert live.payload == old_result.payload
                assert _result_fields(live)[1:] == _result_fields(old_result)[1:]
                assert new_result.strategy not in LINEAGE_STEPS[:-1]
                seen.add(new_result.strategy)
    if name == "legacy_decide_long":
        assert "hard_bound" in seen and len(seen - {"none"}) >= 3, seen


# =========================================================================== fixtures, step by step


def test_actions_reproduce_every_wave1_fixture_byte_for_byte() -> None:
    seg = segment("decide_compaction_input")
    r = PLANNING_ROUND
    steps = [
        ("decide_compacted_step1", cc._lineage_overlay_trim, (r, 768)),
        ("decide_compacted_step5", cc._lineage_overlay_window, (r,)),
        ("decide_compacted_step6", cc._lineage_registry_tail, ()),
        ("decide_compacted_step8", cc._lineage_ledger_rollup, ()),
        ("decide_compacted_step9", cc._lineage_hard_bound, (r,)),
    ]
    for name, action, args in steps:
        assert cc._lineage_apply(seg, action, *args) > 0, name
        assert dumps(seg) == fixture(name)["segment"], name
    again = copy.deepcopy(seg)
    for _, action, args in steps:
        assert cc._lineage_apply(again, action, *args) == 0
    assert dumps(again) == fixture("decide_compacted_twice")["segment"]


def test_planner_ladder_reproduces_fixtures_through_public_entry_point() -> None:
    original = decide_payload(segment("decide_compaction_input"))
    assert lineage_bytes(original) == fixture("decide_compaction_input")["segment"]
    results = walk(original)
    strategies = [result.strategy for result in results]
    assert set(LINEAGE_STEPS) <= set(strategies)
    assert strategies == sorted(strategies, key=LADDER.index)
    for result in results:
        expected = fixture(EXPECTED_AFTER[result.strategy])["segment"]
        assert lineage_bytes(result.payload) == expected, result.strategy
    assert results[-1].strategy == "hard_bound"
    assert not compact_planner_payload(
        original, target_tokens=results[-1].after_tokens_est - 1
    ).fits_budget


def test_compacting_the_compacted_payload_is_a_fixed_point() -> None:
    first = floor(decide_payload(segment("decide_compaction_input")))
    second = floor(first.payload)
    assert lineage_bytes(second.payload) == fixture("decide_compacted_twice")["segment"]
    assert lineage_bytes(second.payload) == lineage_bytes(first.payload)
    assert not second.compacted and second.serialized == first.serialized
    check_conservation(first.payload, second.payload)


def test_finalize_ladder_reproduces_finalize_compacted() -> None:
    payload = finalize_payload(finalize_input_segment())
    assert "round_index" not in payload  # finalize: the planning round comes from the ledger
    result = floor(payload, compact_finalize_payload)
    assert result.strategy == "hard_bound"
    assert lineage_bytes(result.payload) == fixture("finalize_compacted")["segment"]
    assert "accounts" not in result.payload["pinned_facts"]


def test_aggressive_step_one_trims_to_256_outside_latest_round() -> None:
    original = decide_payload(segment("decide_compaction_input"))
    full = compact_planner_payload(original, target_tokens=None)
    result = compact_planner_payload(
        original, target_tokens=full.after_tokens_est - 1, aggressive=True
    )
    assert result.strategy == "lineage_overlay_trim"
    overlay = result.payload["active_intent_contexts"]
    for before, after in zip(original["active_intent_contexts"], overlay, strict=True):
        if after["round"] == PLANNING_ROUND - 1:
            assert after == before
        else:
            assert len(after["detail_text"]) == 256
            cut = before["detail_text"][256:]
            assert after["detail_omitted_bytes"] == len(cut.encode())
    assert result.payload["active_intent_contexts_omitted"]["detail_trimmed"] == 10


# =========================================================================== C-2 monotonic


def test_c2_each_accepted_step_is_strictly_shorter_and_not_more_tokens() -> None:
    seg, planning = synthetic_segment(150)
    original = decide_payload(seg, planning)
    results = walk(original)
    strategies = [result.strategy for result in results]
    assert set(LINEAGE_STEPS) <= set(strategies)
    assert strategies == sorted(strategies, key=LADDER.index)
    assert len(set(strategies)) == len(strategies)
    chars = [len(dumps(original))] + [r.after_chars for r in results]
    tokens = [results[0].before_tokens_est] + [r.after_tokens_est for r in results]
    assert all(a > b for a, b in zip(chars, chars[1:], strict=False))
    assert all(a >= b for a, b in zip(tokens, tokens[1:], strict=False))
    for result in results:
        assert result.after_chars == len(result.serialized)
        assert result.serialized == dumps(result.payload)


def test_c2_aggressive_ladder_names_and_order() -> None:
    seg, planning = synthetic_segment(150)
    results = walk(decide_payload(seg, planning), aggressive=True)
    strategies = [result.strategy for result in results]
    assert strategies[0] == "lineage_overlay_trim"
    assert strategies == sorted(strategies, key=LADDER.index)
    assert "tool_condense" not in strategies


# =========================================================================== C-3 counts


def test_c3_identities_after_every_step_and_totals_written_once() -> None:
    seg, planning = synthetic_segment(150, matrix_rows=150, blocker_rows=40)
    original = decide_payload(seg, planning)
    previous = original
    for result in walk(original):
        check_conservation(original, result.payload)
        check_only_grows(previous, result.payload)
        previous = result.payload
    # independent reprojections from the original, aggressive and reactive
    for kwargs in ({"aggressive": True}, {"mode": "reactive"}):
        check_conservation(original, floor(original, **kwargs).payload)


def test_c3_fixture_steps_keep_identities_and_counts_only_grow() -> None:
    names = (
        ["decide_compaction_input"]
        + [f"decide_compacted_step{n}" for n in (1, 5, 6, 8, 9)]
        + ["decide_compacted_twice"]
    )
    segments = [segment(name) for name in names]
    for before, after in zip(segments, segments[1:], strict=False):
        check_conservation(segments[0], after)
        check_only_grows(before, after)


def test_c3_thirty_two_to_twelve_tail_moves_twenty_cards() -> None:
    seg, planning = synthetic_segment(96)
    original = decide_payload(seg, planning)
    by_strategy = {r.strategy: r.payload for r in walk(original)}
    step8 = by_strategy["lineage_ledger_rollup"]["intent_ledger"]
    step9 = by_strategy["hard_bound"]["intent_ledger"]
    cards8 = [item for item in step8 if not item.get("rollup")]
    cards9 = [item for item in step9 if not item.get("rollup")]
    rolled8 = sum(item["count"] for item in step8 if item.get("rollup"))
    rolled9 = sum(item["count"] for item in step9 if item.get("rollup"))
    assert (len(cards8), rolled8) == (32, 64)
    assert (len(cards9), rolled9) == (12, 84)
    assert rolled9 - rolled8 == 20
    assert [item for item in step9 if item.get("rollup")][0]["rounds"] == [1, cards8[19]["round"]]
    assert cards9 == cards8[-12:]


def test_c3_repeated_folds_conserve_end_counts_in_the_other_bucket() -> None:
    seg, planning = synthetic_segment(300, distinct_ends=20)
    original = decide_payload(seg, planning)
    first = floor(original)
    second = floor(first.payload)
    for payload in (first.payload, second.payload):
        check_conservation(original, payload)
        rollups = [item for item in payload["intent_ledger"] if item.get("rollup")]
        assert len(rollups) == 1
        ends = rollups[0]["end_counts"]
        assert len(ends) == 12 and "other" in ends
        assert sum(ends.values()) == rollups[0]["count"] == 300 - 12
    # Merging rows that already hold "other" accumulates each bucket exactly once.
    cards = seg["intent_ledger"]
    left = cc._lineage_rollup(cards[:100])
    right = cc._lineage_rollup(cards[100:200])
    assert left["end_counts"]["other"] and right["end_counts"]["other"]
    merged = cc._lineage_rollup([left, right, *cards[200:240]])
    direct = cc._lineage_rollup(cards[:240])
    assert sum(merged["end_counts"].values()) == merged["count"] == 240
    assert sum(direct["end_counts"].values()) == direct["count"] == 240
    assert len(merged["end_counts"]) <= 12
    # nested folds never lose or duplicate a card
    nested = cc._lineage_rollup([merged])
    assert nested == merged


def test_c3_matrix_refold_moves_every_row_exactly_once() -> None:
    seg, _ = synthetic_segment(150, matrix_rows=150)
    rows = seg["pinned_facts"]["test_matrix"]
    out, omitted, _ = cc._refold_matrix(rows, 0, 60, 20)
    plain = [row for row in out if not row.get("fold")]
    assert len(plain) == 60 and plain == rows[:60]
    assert len(plain) + sum(r["count"] for r in out if r.get("fold")) + omitted == 150
    again, omitted2, moved = cc._refold_matrix(out, omitted, 40, 20)
    assert omitted2 >= omitted
    assert len([r for r in again if not r.get("fold")]) == 40
    assert 40 + sum(r["count"] for r in again if r.get("fold")) + omitted2 == 150
    _, omitted3, moved3 = cc._refold_matrix(again, omitted2, 40, 20)
    assert (omitted3, moved3) == (omitted2, 0)
    assert moved > 0


# =========================================================================== C-4 hard bound


def _bound(seg: dict[str, Any]) -> int:
    """The maximum size of the lineage-owned keys after step 9, from section 6.2: every list at
    its post-step-9 cap, every element at the largest size the input has (overlay detail at 400
    four-byte characters), every integer at 7 digits."""
    big = 9_999_999

    def widen(value: Any) -> Any:
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            return big
        if isinstance(value, list):
            return [widen(item) for item in value]
        if isinstance(value, dict):
            return {key: widen(item) for key, item in value.items()}
        return value

    def largest(items: list[Any]) -> Any:
        return max((widen(item) for item in items), key=lambda item: len(dumps(item).encode()))

    cards = [item for item in seg["intent_ledger"] if not item.get("rollup")]
    rollup = {
        "rollup": True,
        "rounds": [big, big],
        "count": big,
        "end_counts": {"e" * 48 + str(k): big for k in range(12)},
        "fail": big,
        "review": big,
        "not_clean": big,
        "skipped": big,
        "redacted": big,
    }
    overlay_item = largest(seg["active_intent_contexts"])
    overlay_item["detail_text"] = "\U0001f600" * 400
    facts = seg["pinned_facts"]
    plain = [row for row in facts["test_matrix"] if not row.get("fold")]
    fold = {"fold": True, "verdict": "REVIEW", "profile": "p" * 64, "count": big}
    worst_facts = widen(facts)
    worst_facts["test_matrix"] = [largest(plain)] * 40 + [fold] * 20
    worst_facts["blockers"] = [largest(facts["blockers"])] * 10
    worst = {
        "intent_lineage_guidance": seg["intent_lineage_guidance"],
        "intent_ledger_schema": 1,
        "intent_ledger": [rollup] + [largest(cards)] * 12,
        "intent_ledger_total": big,
        "lineage_unresolved": widen(seg["lineage_unresolved"]),
        "pinned_facts": worst_facts,
        "active_intent_contexts": [overlay_item] * 6,
        "active_intent_contexts_total": big,
        "active_intent_contexts_omitted": widen(seg["active_intent_contexts_omitted"]),
    }
    return len(dumps(worst).encode())


@pytest.mark.parametrize("n", [150, 600, 2400])
def test_c4_lineage_keys_bounded_at_any_run_length(n: int) -> None:
    seg, planning = synthetic_segment(n, matrix_rows=150, blocker_rows=40, mandatory_only=True)
    original = decide_payload(seg, planning)
    result = floor(original)
    assert result.strategy == "hard_bound" and not result.fits_budget
    compacted = result.payload
    check_conservation(original, compacted)
    assert len(lineage_bytes(compacted).encode()) <= _bound(seg)
    ledger = compacted["intent_ledger"]
    assert len(ledger) == 13 and ledger[0]["rollup"] and ledger[0]["count"] == n - 12
    assert len(compacted["active_intent_contexts"]) <= 6
    assert all(len(item["detail_text"]) <= 400 for item in compacted["active_intent_contexts"])
    assert all(
        cc._lineage_rank(item, planning) <= 3 for item in compacted["active_intent_contexts"]
    )
    facts = compacted["pinned_facts"]
    # shed last: lineage_unresolved, accounts, permission_denied blockers and FAIL rows remain
    assert dumps(compacted["lineage_unresolved"]) == dumps(original["lineage_unresolved"])
    assert facts["accounts"] == original["pinned_facts"]["accounts"]
    plain = [row for row in facts["test_matrix"] if not row.get("fold")]
    assert len(plain) == 40 and all(row["verdict"] == "FAIL" for row in plain)
    assert [r for r in facts["test_matrix"] if r.get("fold")]
    assert len(facts["blockers"]) == 10
    assert all(row["class"] == "permission_denied" for row in facts["blockers"])


def test_c4_hard_bound_size_does_not_grow_with_run_length() -> None:
    sizes = []
    for n in (150, 600, 2400):
        seg, planning = synthetic_segment(n, mandatory_only=True)
        sizes.append(len(lineage_bytes(floor(decide_payload(seg, planning)).payload)))
    # Only digits of counts and IDs differ between run lengths.
    assert max(sizes) - min(sizes) < 400


# =========================================================================== C-5 fail closed


def test_c5_fail_closed_at_the_real_minimum() -> None:
    seg, planning = synthetic_segment(150)
    original = decide_payload(seg, planning)
    hard = floor(original)
    assert hard.strategy == "hard_bound"
    t = hard.after_tokens_est
    at_t = compact_planner_payload(original, target_tokens=t)
    assert at_t.fits_budget and at_t.strategy == "hard_bound"
    assert at_t.serialized == hard.serialized
    below = compact_planner_payload(original, target_tokens=t - 1)
    assert not below.fits_budget and below.strategy == "hard_bound"
    assert below.serialized == hard.serialized
    # Fixed tokens (system prompt and tools) count against the same budget.
    shifted = compact_planner_payload(original, target_tokens=t + 99, system_tokens=100)
    assert not shifted.fits_budget


def test_c5_indispensable_data_over_budget_fails_closed_without_shedding_it() -> None:
    seg, planning = synthetic_segment(150)
    seg["lineage_unresolved"]["open_required_work"] = [
        ["w" * 60 + f"{i:04d}", 9] for i in range(32)
    ]
    seg["pinned_facts"]["accounts"] = [
        {
            "origin": "https://" + "o" * 180 + f"{i:02d}.example",
            "account": "a" * 62 + f"{i:02d}",
            "state": "needs_revalidate",
        }
        for i in range(32)
    ]
    ref.check_identities(seg)  # 32 rows replace 32 rows: every section 6.2 identity still holds
    original = decide_payload(seg, planning)
    hard = floor(original)
    indispensable = len(dumps(original["lineage_unresolved"])) + len(
        dumps(original["pinned_facts"]["accounts"])
    )
    budget = cc.estimate_wire_tokens(indispensable)  # cannot hold even these two values
    result = compact_planner_payload(original, target_tokens=budget)
    assert not result.fits_budget and result.strategy == "hard_bound"
    assert result.serialized == hard.serialized
    assert dumps(result.payload["lineage_unresolved"]) == dumps(original["lineage_unresolved"])
    assert result.payload["pinned_facts"]["accounts"] == original["pinned_facts"]["accounts"]


def test_c5_broken_identity_leaves_lineage_keys_untouched() -> None:
    seg = segment("decide_compaction_input")
    seg["intent_ledger_total"] += 1  # the builder's identity is broken: nothing is moved
    original = decide_payload(seg)
    result = floor(original)
    assert not result.fits_budget
    assert lineage_bytes(result.payload) == lineage_bytes(original)
    malformed = decide_payload(segment("decide_compaction_input"))
    malformed["active_intent_contexts"][0]["active_by"] = "o3"  # not a list
    result = floor(malformed)
    # Step 1 does not read ranks and still applies; every rank-reading action is undone whole.
    assert len(result.payload["active_intent_contexts"]) == 16
    assert result.payload["active_intent_contexts_omitted"] == {
        **malformed["active_intent_contexts_omitted"],
        "detail_trimmed": 10,
    }
    ref.check_identities(lineage_of(result.payload))
    assert not result.fits_budget


@pytest.mark.parametrize(
    ("section", "total"),
    [("pinned_facts", "accounts_total"), ("lineage_unresolved", "open_required_work_total")],
)
def test_c5_broken_accounts_or_open_work_identity_undoes_the_action(section, total) -> None:
    # Control: the pinned decide input is consistent and the overlay trim applies.
    control = decide_payload(segment("decide_compaction_input"))
    trim = (cc._lineage_overlay_trim, PLANNING_ROUND, cc._LINEAGE_OVERLAY_DETAIL)
    assert cc._lineage_apply(control, *trim) == 10

    seg = segment("decide_compaction_input")
    seg[section][total] += 1  # kept + omitted no longer equals the total
    broken = decide_payload(seg)
    before = dumps(broken)
    assert cc._lineage_apply(broken, *trim) == 0
    assert dumps(broken) == before
    result = floor(decide_payload(seg))
    assert not result.fits_budget
    assert lineage_bytes(result.payload) == lineage_bytes(decide_payload(seg))


# =========================================================================== C-6 finalize


def test_c6_finalize_fits_normally_aggressively_or_not_at_all() -> None:
    payload = finalize_payload(finalize_input_segment())
    full = compact_finalize_payload(payload, target_tokens=None)
    normal = compact_finalize_payload(payload, target_tokens=full.after_tokens_est)
    assert normal.fits_budget and not normal.compacted
    assert normal.serialized == dumps(payload)

    plain_floor = floor(payload, compact_finalize_payload)
    aggressive_floor = floor(payload, compact_finalize_payload, aggressive=True)
    assert aggressive_floor.after_tokens_est < plain_floor.after_tokens_est
    budget = aggressive_floor.after_tokens_est
    first = compact_finalize_payload(payload, target_tokens=budget)
    assert not first.fits_budget  # the caller's first, non-aggressive attempt
    second = compact_finalize_payload(payload, target_tokens=budget, aggressive=True)
    assert second.fits_budget
    ref.check_identities(lineage_of(second.payload))

    neither = [
        compact_finalize_payload(payload, target_tokens=budget - 1, aggressive=aggressive)
        for aggressive in (False, True)
    ]
    # Both attempts fail, so build_finalize_messages raises its existing terminal error.
    assert not any(result.fits_budget for result in neither)


# =========================================================================== section 7.1 seams


def test_pinned_references_read_latest_round_from_overlay() -> None:
    payload = decide_payload(segment("decide_compaction_input"))
    assert "prior_summaries" not in payload
    pinned = cc._pinned_references(payload)
    latest = {item["id"] for item in payload["active_intent_contexts"] if item["round"] == 10}
    older = {item["id"] for item in payload["active_intent_contexts"] if item["round"] < 10}
    assert latest and latest <= pinned
    assert not older & pinned


def test_compacted_lineage_state_gets_the_lineage_guidance_variant() -> None:
    result = floor(decide_payload(segment("decide_compaction_input")))
    guidance = result.payload["state_compaction_guidance"]
    assert guidance == cc._LINEAGE_COMPACTION_GUIDANCE
    for key in (
        "intent_ledger_total",
        "active_intent_contexts_omitted",
        "test_matrix_omitted_count",
        "blockers_omitted_count",
        "rollup",
    ):
        assert key in guidance
    assert "prior_summaries_guidance" not in result.payload
    assert "prior_summaries" not in result.payload


def test_action_that_breaks_an_identity_is_undone_whole() -> None:
    seg = segment("decide_compaction_input")
    before = dumps(seg)

    def drop_card(payload: dict[str, Any]) -> int:
        payload["intent_ledger"].pop()  # forgets a card without counting it anywhere
        payload["active_intent_contexts_omitted"]["detail_trimmed"] += 1
        return 1

    def rewrite_total(payload: dict[str, Any]) -> int:
        payload["intent_ledger"].pop()
        payload["intent_ledger_total"] -= 1  # totals are written once, never rewritten
        return 1

    for action in (drop_card, rewrite_total):
        assert cc._lineage_apply(seg, action) == 0
        assert dumps(seg) == before


def test_planning_round_from_ledger_when_payload_has_no_round_index() -> None:
    seg = segment("decide_compaction_input")
    assert cc._lineage_planning_round(seg) == PLANNING_ROUND
    assert cc._lineage_planning_round({**seg, "round_index": 30}) == 30
    assert cc._lineage_planning_round(segment("decide_compacted_step9")) == PLANNING_ROUND


def test_payload_that_fits_keeps_its_bytes() -> None:
    original = decide_payload(segment("decide_compaction_input"))
    result = compact_planner_payload(original, target_tokens=10**9)
    assert not result.compacted and result.serialized == dumps(original)
    assert result.payload == original
