"""Planner-view folding of the intent ledger (Iteration 29).

A pure, subtractive pass over the decide payload that `LineagePayloadBuilder` already built. It
reads nothing but that payload and the IDs its caller pins, so the `IntentContextStore`, the
snapshot, the `LineageHandoff`, `verify_round_input` and `disclose_prior_intent` are untouched:
every record stays stored, archived and citable through `prior_intent_refs`. Only what the
planner model reads shrinks. Every string a folded row carries is copied from the card it
replaces, so the pass adds no egress.

Sliding window (`fold_planner_ledger`): a card of the last `LEDGER_FULL_ROUNDS` rounds keeps its
bytes, and so does an older card that is unresolved (REVIEW outcome, blocker, not clean, skipped,
omitted outcomes) or pinned (open required work, the overlay, the pinned registries, the active
queues, the latest successful login of an account). Every other older card becomes one compact
row that stays at the card's position in `intent_ledger`, so `intent_ledger_total`, the
compaction identities (`context_compaction._lineage_identities`) and `payload_intent_ids` hold
unchanged. A payload in which nothing folds is returned as the same object: a short run keeps its
bytes.

Minimal mode (`minimal=True`, the planner's one retry after a model refusal): every card folds,
the overlay records move to their omitted counts, findings keep their structured keys and prior
decision summaries are cut whole.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from base_harness.context_compaction import rollup_ledger_rows

__all__ = [
    "FOLDED_SUMMARY_KEY",
    "LEDGER_FULL_ROUNDS",
    "MAX_FOLDED_ROWS",
    "fold_planner_ledger",
]

LEDGER_FULL_ROUNDS = 5
# Compact rows kept by ID. Beyond it the oldest rows merge into one rollup row (the shape the
# compaction ladder already uses), which bounds the folded part for a run of any length.
MAX_FOLDED_ROWS = 128
FOLDED_SUMMARY_KEY = "folded_completed"

# Restated from lineage_payload (which the planner loads lazily, as an optional seam); a test
# pins the three to that module's values.
_FINDING_FOLD_KEYS: tuple[str, ...] = (
    "vulnerability_id", "id", "check", "verdict", "title", "target", "reason_code",
    "assurance_tier", "status", "intent_id", "source_intent_id", "worker_run_id", "call_ids",
    "evidence_ids", "evidence_omitted_count",
)
_FINDINGS_FOLDED_KEY = "findings_folded"
_DECISION_FOLD_MARK = "...[folded]"
_LEDGER_KEY = "intent_ledger"
_INSERT_AFTER = "intent_ledger_total"
_VERDICT_KEYS = {"PASS": "pass", "FAIL": "fail", "REVIEW": "review"}
_OVERLAY_DROP_KEYS = {1: "o4", 2: "o3", 3: "o1_latest", 4: "o1_older", 5: "o2"}
_SHAREABLE = "shareable"
# bola_candidates[].status values after which the candidate needs no further work.
_BOLA_SETTLED = frozenset({"attempted", "out_of_scope"})
_SETTLED_VERDICTS = frozenset({"PASS", "FAIL"})

_NOTE = (
    "Older finished intent_ledger cards are shown as compact rows (folded true): id, round,"
    " profile, subject, end and the outcome counts pass, fail and review. That work ran and its"
    " full record is still stored: its id is taken, and it may still be named in"
    " prior_intent_refs. A row with rollup true counts older rows merged by round. count, pass,"
    " fail and review here are totals over all folded rows. Folded is not the same as not"
    " performed: do not assign the same work again only because its detail is not shown."
)
_ATTEMPTS_NOTE = (
    "Compact rows represent folded historical attempts. The count includes skipped and unfinished"
    " attempts. Individual rows retain their id, end and any skip reason. A rollup row represents"
    " the number of attempts in its count. Pass, fail and review are recorded outcome totals."
)
_MINIMAL_NOTE = (
    " This is a reduced view of the same run state: every card is folded and the detail of"
    " earlier work is omitted. Plan from the objective, the listed accounts, the queues and the"
    " blockers."
)


def _is_card(item: Any) -> bool:
    return (
        isinstance(item, dict) and item.get("rollup") is not True
        and item.get("folded") is not True and type(item.get("id")) is str
        and type(item.get("round")) is int and type(item.get("profile")) is str
        and type(item.get("subject")) is str and type(item.get("end")) is str
        and isinstance(item.get("outcomes"), list)
    )


def _verdict_counts(card: Mapping[str, Any]) -> dict[str, int] | None:
    """Outcome rows counted by verdict; None when a row is not `[check, verdict, ...]`."""
    counts = dict.fromkeys(_VERDICT_KEYS.values(), 0)
    for row in card["outcomes"]:
        if not isinstance(row, list) or len(row) < 2 or row[1] not in _VERDICT_KEYS:
            return None
        counts[_VERDICT_KEYS[row[1]]] += 1
    return counts


def _settled(card: Mapping[str, Any], counts: Mapping[str, int]) -> bool:
    """Ran, ended clean and shareable, with every outcome shown and none of them REVIEW."""
    return (
        card.get("clean") is True and card.get("vis") == _SHAREABLE and card.get("skip") == ""
        and not card.get("blockers") and not card.get("blockers_omitted")
        and not card.get("outcomes_omitted") and not counts["review"]
    )


def _fold_row(card: Mapping[str, Any], counts: Mapping[str, int]) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": card["id"], "round": card["round"], "profile": card["profile"],
        "subject": card["subject"], "end": card["end"], "folded": True,
        "pass": counts["pass"], "fail": counts["fail"],
    }
    # Present only when they say something: a settled row needs none of them.
    if counts["review"]:
        row["review"] = counts["review"]
    if card.get("vis") != _SHAREABLE and type(card.get("vis")) is str:
        row["vis"] = card["vis"]
    if card.get("skip") and type(card.get("skip")) is str:
        row["skip"] = card["skip"]
    if type(card.get("attempt")) is int and card["attempt"] != 1:
        row["attempt"] = card["attempt"]
    return row


def _ids(rows: Any, key: str, keep: Any = None) -> Iterable[str]:
    """String IDs under `key` (a string or a list of strings) of the dict rows `keep` accepts."""
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, Mapping) or (keep is not None and not keep(row)):
            continue
        value = row.get(key)
        for item in value if isinstance(value, list) else (value,):
            if type(item) is str and item:
                yield item


def _template_group(unit: Mapping[str, Any]) -> tuple[Any, Any]:
    """The (context, template) pair one SQLi test record covers; unreadable parts read as None."""
    context, template = unit.get("context"), unit.get("template")
    return (context if type(context) is str else None,
            template if type(template) is str else None)


def _payload_pins(payload: Mapping[str, Any]) -> set[str]:
    """Intent IDs the payload itself still works with: a card named here keeps its detail."""
    pins = set(_ids(payload.get("active_intent_contexts"), "id"))
    facts = payload.get("pinned_facts")
    if isinstance(facts, Mapping):
        pins.update(_ids(facts.get("blockers"), "intent_ids"))
        pins.update(_ids(facts.get("test_matrix"), "intent_id",
                         lambda row: row.get("verdict") == "REVIEW"))
    for key in ("incomplete_work", "worker_budget_stops", "failed_candidates"):
        pins.update(_ids(payload.get(key), "intent_id"))
    assessed = {
        row.get("candidate_id") for row in payload.get("candidate_assessments") or ()
        if isinstance(row, Mapping) and row.get("verdict") in _SETTLED_VERDICTS
    }
    pins.update(_ids(payload.get("input_candidates"), "source_intent_id",
                     lambda row: row.get("candidate_id") not in assessed))
    pins.update(_ids(payload.get("candidate_assessments"), "intent_id",
                     lambda row: row.get("verdict") not in _SETTLED_VERDICTS))
    pins.update(_ids(payload.get("bola_candidates"), "source_intent_id",
                     lambda row: row.get("status") not in _BOLA_SETTLED))
    pins.update(_ids(payload.get("bola_inventory_gaps"), "source_intent_id"))
    queue = payload.get("sqli_input_queue")
    if isinstance(queue, Mapping):
        # tested, last_verdict and tested_intent_ids are per path template, not per parameter
        # (input_queue.build_sqli_input_queue), and sqli_guidance_lineage.md sends the planner to
        # the ledger card of each tested intent to see which parameter it was assigned. A
        # settled verdict therefore closes only a template that shows a single parameter.
        units = queue.get("units")
        shown: dict[tuple[Any, Any], int] = {}
        for row in units if isinstance(units, list) else ():
            if isinstance(row, Mapping):
                shown[_template_group(row)] = shown.get(_template_group(row), 0) + 1
        pins.update(_ids(units, "tested_intent_ids",
                         lambda row: row.get("last_verdict") not in _SETTLED_VERDICTS
                         or shown[_template_group(row)] > 1))
    return pins


def _resolved(cards: list[tuple[int, dict[str, Any], dict[str, int]]]) -> set[int]:
    """Ledger positions of unsettled cards that a later settled card of the same non-empty
    subject and profile supersedes (the overlay's O3 rule, `_resolved_by_later_clean`)."""
    last_settled: dict[tuple[str, str], int] = {}
    for position, card, counts in cards:
        if card["subject"] and _settled(card, counts):
            last_settled[(card["subject"], card["profile"])] = position
    return {
        position for position, card, counts in cards
        if not _settled(card, counts)
        and last_settled.get((card["subject"], card["profile"]), -1) > position
    }


def _drop_overlay(payload: dict[str, Any], planning_round: int) -> None:
    """Minimal mode: every overlay record moves to its rule's omitted count (the compaction
    ladder's accounting). Data the pass cannot read is left exactly as it was."""
    items = payload.get("active_intent_contexts")
    omitted = payload.get("active_intent_contexts_omitted")
    if not isinstance(items, list) or not items or not isinstance(omitted, Mapping):
        return
    moved = dict(omitted)
    for item in items:
        held = item.get("active_by") if isinstance(item, Mapping) else None
        if not isinstance(held, list):
            return
        if "o4" in held:
            rank = 1
        elif "o3" in held:
            rank = 2
        elif "o1" in held:
            rank = 3 if item.get("round") == planning_round - 1 else 4
        else:
            rank = 5
        key = _OVERLAY_DROP_KEYS[rank]
        if type(moved.get(key)) is not int:
            return
        moved[key] += 1
    payload["active_intent_contexts"] = []
    payload["active_intent_contexts_omitted"] = moved


def _minimal_history(payload: dict[str, Any]) -> None:
    """Minimal mode: findings keep `_FINDING_FOLD_KEYS`; decision summaries are cut whole."""
    from .lineage_payload import _fold_finding

    findings = payload.get("findings")
    if isinstance(findings, list):
        folded = 0
        rows: list[Any] = []
        for row in findings:
            if isinstance(row, Mapping) and any(key not in _FINDING_FOLD_KEYS for key in row):
                rows.append(_fold_finding(row))
                folded += 1
            else:
                rows.append(row)
        if folded:
            before = payload.get(_FINDINGS_FOLDED_KEY)
            payload["findings"] = rows
            payload[_FINDINGS_FOLDED_KEY] = (before if type(before) is int else 0) + folded
    decisions = payload.get("prior_decisions")
    if isinstance(decisions, list):
        payload["prior_decisions"] = [
            {**decision, "summary": _DECISION_FOLD_MARK}
            if isinstance(decision, Mapping) and decision.get("summary")
            and isinstance(decision["summary"], str) else decision
            for decision in decisions
        ]


def fold_planner_ledger(
    payload: Mapping[str, Any], *, planning_round: int,
    pinned_intent_ids: Iterable[str] = (), window: int = LEDGER_FULL_ROUNDS,
    minimal: bool = False,
) -> dict[str, Any] | Mapping[str, Any]:
    """The decide payload with its older settled ledger cards folded (module docstring).

    `payload` is not mutated. When no card folds (and `minimal` is false) the same object is
    returned. A payload without a list `intent_ledger`, or one already folded, is returned as is.
    """
    ledger = payload.get(_LEDGER_KEY)
    if not isinstance(ledger, list) or FOLDED_SUMMARY_KEY in payload:
        return payload
    if type(window) is not int or window < 0:
        raise ValueError("window must be a non-negative integer")
    horizon = planning_round if minimal else planning_round - window
    cards: list[tuple[int, dict[str, Any], dict[str, int]]] = []
    for position, item in enumerate(ledger):
        if _is_card(item) and item["round"] < horizon:
            counts = _verdict_counts(item)
            if counts is not None:
                cards.append((position, item, counts))
    if minimal:
        folding = {position: _fold_row(card, counts) for position, card, counts in cards}
    else:
        if not cards:
            return payload
        pins = _payload_pins(payload) | {i for i in pinned_intent_ids if type(i) is str}
        resolved = _resolved([
            (position, item, counts) for position, item in enumerate(ledger)
            if _is_card(item) and (counts := _verdict_counts(item)) is not None
        ])
        folding = {
            position: _fold_row(card, counts) for position, card, counts in cards
            if card["id"] not in pins and (_settled(card, counts) or position in resolved)
        }
        if not folding:
            return payload
    out = dict(payload)
    rows = [folding.get(position, item) for position, item in enumerate(ledger)]
    excess = len(folding) - MAX_FOLDED_ROWS
    if excess > 0:
        oldest = sorted(folding)[:excess]
        merged = rollup_ledger_rows(
            [item for item in ledger if isinstance(item, dict) and item.get("rollup") is True]
            + [folding[position] for position in oldest]
        )
        drop = set(oldest)
        rows = [merged] + [
            item for position, item in enumerate(rows)
            if position not in drop
            and not (isinstance(item, dict) and item.get("rollup") is True)
        ]
    out[_LEDGER_KEY] = rows
    if minimal:
        _drop_overlay(out, planning_round)
        _minimal_history(out)
    rounds = [row["round"] for row in folding.values()]
    note = _NOTE
    if any(row.get("skip") or row["end"] != "completed" for row in folding.values()):
        note = _ATTEMPTS_NOTE
    summary: dict[str, Any] = {
        "count": len(folding),
        "rounds": [min(rounds), max(rounds)] if rounds else [],
        "pass": sum(row["pass"] for row in folding.values()),
        "fail": sum(row["fail"] for row in folding.values()),
        "review": sum(row.get("review", 0) for row in folding.values()),
        "full_rounds": 0 if minimal else window,
        "minimal": minimal,
        "note": note + (_MINIMAL_NOTE if minimal else ""),
    }
    ordered: dict[str, Any] = {}
    for key, value in out.items():
        if key == _FINDINGS_FOLDED_KEY and "findings" in out:
            continue  # placed right after findings, where the builder puts it
        ordered[key] = value
        if key == _INSERT_AFTER:
            ordered[FOLDED_SUMMARY_KEY] = summary
        if key == "findings" and _FINDINGS_FOLDED_KEY in out:
            ordered[_FINDINGS_FOLDED_KEY] = out[_FINDINGS_FOLDED_KEY]
    if FOLDED_SUMMARY_KEY not in ordered:
        ordered[FOLDED_SUMMARY_KEY] = summary
    return ordered
