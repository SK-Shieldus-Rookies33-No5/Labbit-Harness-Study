"""Change lists between two planner state payloads (`planner/round_delta.py`).

Contract owner: `state_delta` and `apply_state_delta`. A planner round that continues the
previous round's conversation sends the model only the change list, so the list must rebuild
the new payload exactly. If it does not, the model plans from a state the host does not hold:
it cites identifiers the host has dropped, or misses work the host added.

Every expected value is the `new` payload written in the test: a change list is correct when
applying it to `old` gives `new`. The shapes checked by name (append, identity selector,
splice) are the ones `prompts/planner/round_update.md` describes to the model.
"""

from __future__ import annotations

import copy
import json
import random

import pytest

from base_harness.planner.round_delta import (
    DeltaError,
    apply_state_delta,
    same_json,
    state_delta,
)

CARD = {"id": "r1_map", "round": 1, "end": "completed", "outcomes": [["sqli", "PASS"]]}
FINDING = {"check": "sqli", "intent_id": "r1_map", "rationale": "long text " * 20}
FOLDED = {"check": "sqli", "intent_id": "r1_map"}


def _rebuilds(old, new) -> list[dict]:
    before = copy.deepcopy(old)
    changes = state_delta(old, new)
    assert same_json(apply_state_delta(old, changes), new)
    assert old == before  # neither function changes its input
    # The change list is plain JSON: it survives the wire unchanged.
    assert json.loads(json.dumps(changes)) == changes
    return changes


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ({"a": 1, "b": {"c": [1, 2]}}, {"a": 1, "b": {"c": [1, 2]}}),
        ({"a": 1}, {"a": 2, "b": "new"}),
        ({"a": 1, "gone": {"x": 1}}, {"a": 1}),
        ({"budgets": {"steps": 9, "intents": 3}}, {"budgets": {"steps": 7, "intents": 3}}),
        ({"a": [1, 2]}, {"a": {"now": "an object"}}),
        ({"a": 1}, {"a": True}),
        ({"a": 1}, {"a": 1.0}),
        ({"a": None}, {"a": ""}),
        ({"assets": ["/a", "/b"]}, {"assets": ["/a", "/b", "/c", "/d"]}),
        ({"assets": ["/a", "/b", "/c"]}, {"assets": ["/a", "/c"]}),
        ({"assets": ["/a", "/b"]}, {"assets": []}),
        ({"assets": []}, {"assets": ["/a"]}),
        ({"ledger": [CARD]}, {"ledger": [{**CARD, "end": "failed"}, {**CARD, "id": "r2_x"}]}),
        ({"ledger": [CARD, {**CARD, "id": "b"}]}, {"ledger": [{**CARD, "id": "b"}, CARD]}),
        ({"ledger": [CARD, {**CARD, "id": "b"}]}, {"ledger": [{**CARD, "id": "b"}]}),
        ({"findings": [FINDING, FINDING, FINDING]}, {"findings": [FOLDED, FINDING, FINDING]}),
        ({"findings": [FINDING, FINDING]}, {"findings": [FINDING, FOLDED, FINDING, FOLDED]}),
        ({"nested": {"rows": [[1, 2], [3]]}}, {"nested": {"rows": [[1, 2], [3, 4], [5]]}}),
    ],
)
def test_the_change_list_rebuilds_the_new_payload(old, new):
    _rebuilds(old, new)


def test_equal_payloads_have_no_changes_whatever_the_key_order():
    assert state_delta({"a": 1, "b": [1, {"c": 2}]}, {"b": [1, {"c": 2}], "a": 1}) == []


def test_a_list_that_only_grew_is_sent_as_its_new_items():
    old = {"discovered_assets": [{"kind": "url", "value": "/a"}]}
    new = {"discovered_assets": [*old["discovered_assets"], {"kind": "url", "value": "/b"}]}
    assert _rebuilds(old, new) == [
        {"op": "append", "path": ["discovered_assets"], "items": [{"kind": "url", "value": "/b"}]}
    ]


def test_a_record_is_addressed_by_its_identity_field_never_by_position():
    old = {"intent_ledger": [CARD, {**CARD, "id": "r1_login", "end": "running"}]}
    new = {"intent_ledger": [CARD, {**CARD, "id": "r1_login", "end": "completed"},
                             {**CARD, "id": "r2_sqli"}]}
    assert _rebuilds(old, new) == [
        {"op": "set", "path": ["intent_ledger", {"id": "r1_login"}, "end"],
         "value": "completed"},
        {"op": "append", "path": ["intent_ledger"], "items": [{**CARD, "id": "r2_sqli"}]},
    ]


def test_a_record_that_left_the_list_is_removed_by_identity():
    old = {"active": [{"id": "a", "detail": "x" * 50}, {"id": "b", "detail": "y" * 50}]}
    new = {"active": [{"id": "b", "detail": "y" * 50}, {"id": "c", "detail": "z" * 50}]}
    assert _rebuilds(old, new) == [
        {"op": "remove", "path": ["active", {"id": "a"}]},
        {"op": "append", "path": ["active"], "items": [{"id": "c", "detail": "z" * 50}]},
    ]


def test_an_id_field_is_preferred_and_another_unique_short_field_is_the_fallback():
    by_id = state_delta(
        {"rows": [{"round": 1, "candidate_id": "c1", "state": "open", "note": "n" * 40}]},
        {"rows": [{"round": 1, "candidate_id": "c1", "state": "done", "note": "n" * 40}]},
    )
    assert by_id == [
        {"op": "set", "path": ["rows", {"candidate_id": "c1"}, "state"], "value": "done"}
    ]
    decisions = [{"round_index": n, "action": "continue", "summary": "s" * 80} for n in (1, 2)]
    folded = [{**decisions[0], "summary": "...[folded]"}, decisions[1]]
    assert _rebuilds({"prior_decisions": decisions}, {"prior_decisions": folded}) == [
        {"op": "set", "path": ["prior_decisions", {"round_index": 1}, "summary"],
         "value": "...[folded]"}
    ]


def test_records_without_an_identity_change_by_splices_counted_on_the_old_list():
    # Findings share intent ids and can repeat, so nothing names one of them.
    xss, redirect, new_one = (
        {**FINDING, "check": check} for check in ("xss", "redirect", "injection")
    )
    folded_redirect = {**FOLDED, "check": "redirect"}
    old = {"findings": [FINDING, xss, redirect, xss]}
    new = {"findings": [FOLDED, xss, folded_redirect, xss, new_one]}
    changes = _rebuilds(old, new)
    # Highest position first: each `at` still counts from the list before the update.
    assert changes == [
        {"op": "splice", "path": ["findings"], "at": 2, "removed": 1,
         "items": [folded_redirect]},
        {"op": "splice", "path": ["findings"], "at": 0, "removed": 1, "items": [FOLDED]},
        {"op": "append", "path": ["findings"], "items": [new_one]},
    ]


def test_reordered_records_fall_back_to_splices_and_still_rebuild():
    first, second = CARD, {**CARD, "id": "b"}
    changes = _rebuilds({"ledger": [first, second]}, {"ledger": [second, first]})
    assert {change["op"] for change in changes} <= {"splice", "append", "set"}
    assert all({"id": "b"} not in change["path"] for change in changes)


def test_a_subtree_is_replaced_whole_when_its_changes_would_be_longer():
    old = {"queue": {"a": 1, "b": 2, "c": 3}}
    new = {"queue": {"x": 1}}
    assert _rebuilds(old, new) == [{"op": "set", "path": ["queue"], "value": {"x": 1}}]


def test_random_edits_of_a_state_shaped_payload_always_rebuild():
    rng = random.Random(35)

    def record(n: int) -> dict:
        return {"id": f"i{n}", "round": n % 7, "end": rng.choice(["completed", "failed"]),
                "outcomes": [[rng.choice(["sqli", "xss"]), rng.choice(["PASS", "FAIL"])]]}

    def finding() -> dict:
        return {"check": rng.choice(["sqli", "xss"]), "intent_id": f"i{rng.randrange(6)}",
                "rationale": "r" * rng.randrange(0, 60)}

    state = {"round_index": 1, "intent_ledger": [record(n) for n in range(4)],
             "findings": [finding() for _ in range(5)], "assets": ["/a", "/b"],
             "budgets": {"steps": 100, "intents": 9}, "guidance": "fixed text"}
    serial = 10
    for _ in range(300):
        new = copy.deepcopy(state)
        new["round_index"] += 1
        new["budgets"]["steps"] -= rng.randrange(0, 5)
        for _ in range(rng.randrange(0, 4)):
            edit = rng.randrange(8)
            ledger, findings = new["intent_ledger"], new["findings"]
            if edit == 0:
                serial += 1
                ledger.append(record(serial))
            elif edit == 1 and ledger:
                rng.choice(ledger)["end"] = "folded"
            elif edit == 2 and ledger:
                ledger.pop(rng.randrange(len(ledger)))
            elif edit == 3:
                findings.insert(rng.randrange(len(findings) + 1), finding())
            elif edit == 4 and findings:
                findings[rng.randrange(len(findings))] = {"check": "sqli", "intent_id": "i0"}
            elif edit == 5 and findings:
                findings.pop(rng.randrange(len(findings)))
            elif edit == 6:
                new["assets"].append(f"/asset{rng.randrange(1000)}")
            elif rng.random() < 0.5:
                new["login_guidance"] = "appears once"
            else:
                rng.shuffle(ledger)
        _rebuilds(state, new)
        state = new


@pytest.mark.parametrize(
    "change",
    [
        {"op": "set", "path": [], "value": 1},
        {"op": "set", "path": ["missing", "field"], "value": 1},
        {"op": "remove", "path": ["missing"]},
        {"op": "rename", "path": ["a"]},
        {"op": "append", "path": ["a"], "items": [1]},
        {"op": "append", "path": ["rows"], "items": "not a list"},
        {"op": "splice", "path": ["rows"], "at": 2, "removed": 1, "items": []},
        {"op": "splice", "path": ["rows"], "at": -1, "removed": 0, "items": []},
        {"op": "set", "path": ["rows", {"id": "absent"}], "value": {}},
        {"op": "remove", "path": ["rows", {"id": "dup"}]},
        {"op": "set", "path": ["rows", {"id": "x", "round": 1}], "value": {}},
        {"op": "set", "path": ["a", {"id": "x"}], "value": {}},
    ],
)
def test_a_change_that_does_not_fit_the_payload_is_refused(change):
    state = {"a": 1, "rows": [{"id": "dup"}, {"id": "dup"}]}
    with pytest.raises(DeltaError):
        apply_state_delta(state, [change])
