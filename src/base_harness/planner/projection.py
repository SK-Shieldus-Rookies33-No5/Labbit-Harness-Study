"""Planner-view projections of the intent ledger (Iteration 49, Track A).

`LedgerProjector` is the seam between the decide payload the lineage builder made and the view
the planner model reads. Like `ledger_folding`, a projector is subtractive and planner-view only:
the stored records, `verify_round_input` and `prior_intent_refs` are untouched.

- `SlidingWindowProjector` (the default) is `fold_planner_ledger` unchanged: same arguments,
  same bytes.
- `StablePrefixProjector` folds whole rounds into immutable SHA-256 markers and keeps every
  marker byte-identical once made, so the request prefix the provider caches survives later
  rounds. Folding starts only when the request crosses `threshold_bytes`, and then folds every
  eligible round in one batch. One folded round per planner turn can be restored with `recall`,
  verified against its digest. Adapted from the intent-lineage-harness reference design
  (`planner/projection.py`, DESIGN.md "입력 배치와 원문 보존").

A marker is also a valid compaction rollup row (`rollup`, `rounds`, `count`, `end_counts` and the
totals of `context_compaction.rollup_ledger_rows`), so `intent_ledger_total` and the compaction
identities (`context_compaction._lineage_identities`) hold over a projected ledger.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any, Protocol, runtime_checkable

from base_harness.context_compaction import rollup_ledger_rows

from .ledger_folding import (
    FOLDED_SUMMARY_KEY,
    LEDGER_FULL_ROUNDS,
    _fold_row,
    _is_card,
    _payload_pins,
    _settled,
    _verdict_counts,
    fold_planner_ledger,
)

__all__ = [
    "PROTECT_RECENT_ROUNDS",
    "RECALLED_KEY",
    "LedgerProjector",
    "SlidingWindowProjector",
    "StablePrefixProjector",
    "canonical_json",
    "round_digest",
]

PROTECT_RECENT_ROUNDS = 2
RECALLED_KEY = "recalled_round"
_LEDGER_KEY = "intent_ledger"
_INSERT_AFTER = "intent_ledger_total"
_CLOSED_STATUSES = frozenset({"satisfied", "closed", "done", "met"})

_MARKER_NOTE = (
    "An intent_ledger row with folded_round stands for every card of that round, which all"
    " ended settled: intents lists each card's id, profile, subject, end and outcome counts, and"
    " sha256 is the digest of the full cards, which are still stored and citable in"
    " prior_intent_refs. Folded is not the same as not performed: do not assign the same work"
    " again only because its detail is not shown. The rollup fields of the row count its cards"
    " like any rollup row."
)


def canonical_json(value: Any) -> str:
    """Key-sorted, compact, non-ASCII-preserving JSON: the digest input of a folded round."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _size(value: Any) -> int:
    """UTF-8 bytes of `value` as the planner request serializes it (`json.dumps`, no ASCII
    escaping), the measure of the threshold and the recall budget."""
    return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))


def round_digest(cards: Iterable[Mapping[str, Any]]) -> str:
    """SHA-256 of the canonical JSON of one round's full cards, in ledger order."""
    return hashlib.sha256(canonical_json(list(cards)).encode("utf-8")).hexdigest()


@runtime_checkable
class LedgerProjector(Protocol):
    """Planner-view projection of a decide payload's `intent_ledger`.

    `project` never mutates `payload`. `recall` restores one folded round of `full_payload`
    into `projected_payload` or raises `ValueError`; it never truncates silently.
    """

    def project(
        self, payload: Mapping[str, Any], *, current_round: int,
        pinned_ids: Iterable[str] = (), minimal: bool = False,
        threshold_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]: ...

    def recall(
        self, projected_payload: Mapping[str, Any], full_payload: Mapping[str, Any],
        round_index: int, *, budget_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]: ...


class SlidingWindowProjector:
    """The Iteration 29 sliding window (`fold_planner_ledger`), byte for byte."""

    def __init__(self, window: int = LEDGER_FULL_ROUNDS) -> None:
        self.window = window

    def project(
        self, payload: Mapping[str, Any], *, current_round: int,
        pinned_ids: Iterable[str] = (), minimal: bool = False,
        threshold_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]:
        # The window folds on every round; the byte threshold does not apply to it.
        del threshold_bytes, system_bytes
        return dict(fold_planner_ledger(
            payload, planning_round=current_round, pinned_intent_ids=pinned_ids,
            window=self.window, minimal=minimal,
        ))

    def recall(
        self, projected_payload: Mapping[str, Any], full_payload: Mapping[str, Any],
        round_index: int, *, budget_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]:
        raise ValueError("recall is not supported by SlidingWindowProjector")


def _closed_requirements(payload: Mapping[str, Any]) -> set[str]:
    """Closed requirement IDs of `requirement_progress` (a mapping of ID to a status string or
    to a mapping with `status`, or a list of rows with `id` and `status`). Absent means none."""
    progress = payload.get("requirement_progress")
    rows: Iterable[tuple[Any, Any]] = ()
    if isinstance(progress, Mapping):
        rows = progress.items()
    elif isinstance(progress, list):
        rows = ((row.get("id"), row) for row in progress if isinstance(row, Mapping))
    closed: set[str] = set()
    for key, value in rows:
        status = value.get("status") if isinstance(value, Mapping) else value
        if type(key) is str and status in _CLOSED_STATUSES:
            closed.add(key)
    return closed


def _requirements_closed(card: Mapping[str, Any], closed: set[str]) -> bool:
    linked = card.get("requirement_ids")
    if linked is None:
        return True
    if not isinstance(linked, list):
        return False  # unreadable links: keep the round
    return all(type(i) is str and i in closed for i in linked)


def _intent_row(card: Mapping[str, Any], counts: Mapping[str, int]) -> dict[str, Any]:
    """`ledger_folding._fold_row` without the keys the marker already states."""
    row = _fold_row(card, counts)
    del row["round"], row["folded"]
    row.setdefault("review", counts["review"])
    return row


class StablePrefixProjector:
    """Threshold-triggered batch folding of whole rounds into immutable SHA-256 markers.

    A round is eligible when it is older than the newest `protect_recent_rounds` rounds and
    every item of it is a readable card that is settled (clean, shareable, not skipped, no
    blocker, no omitted outcome, no REVIEW), not pinned (`pinned_ids` or the IDs the payload
    still works with) and whose `requirement_ids`, when present, are all closed in
    `requirement_progress`. A marker is made once per round, cached in `_folded` and reused
    unchanged on every later round; it is applied only while its round's cards still hash to
    its digest and the round is not pinned.
    """

    def __init__(
        self, *, threshold_bytes: int | None = None,
        protect_recent_rounds: int = PROTECT_RECENT_ROUNDS,
    ) -> None:
        if threshold_bytes is not None and (
            type(threshold_bytes) is not int or threshold_bytes <= 0
        ):
            raise ValueError("threshold_bytes must be a positive integer")
        if type(protect_recent_rounds) is not int or protect_recent_rounds < 0:
            raise ValueError("protect_recent_rounds must be a non-negative integer")
        self.threshold_bytes = threshold_bytes
        self.protect_recent_rounds = protect_recent_rounds
        self._folded: dict[int, dict[str, Any]] = {}

    @property
    def folded(self) -> Mapping[int, Mapping[str, Any]]:
        return dict(self._folded)

    @staticmethod
    def _rounds(ledger: list[Any]) -> dict[int, list[int]]:
        """Ledger positions by round, for the rounds whose every item is a readable card (a
        round that also holds a compact row or an unreadable card is never folded)."""
        by_round: dict[int, list[int]] = {}
        mixed: set[int] = set()
        for position, item in enumerate(ledger):
            if not isinstance(item, Mapping):
                continue
            rnd = item.get("round")
            if type(rnd) is not int:
                continue
            by_round.setdefault(rnd, []).append(position)
            if not _is_card(item) or _verdict_counts(item) is None:
                mixed.add(rnd)
        return {rnd: positions for rnd, positions in by_round.items() if rnd not in mixed}

    def _protected(
        self, payload: Mapping[str, Any], ledger: list[Any], by_round: dict[int, list[int]],
        current_round: int, pinned_ids: Iterable[str],
    ) -> set[int]:
        pins = _payload_pins(payload) | {i for i in pinned_ids if type(i) is str}
        closed = _closed_requirements(payload)
        horizon = current_round - self.protect_recent_rounds
        protected: set[int] = set()
        for rnd, positions in by_round.items():
            if rnd >= horizon:
                protected.add(rnd)
                continue
            for position in positions:
                card = ledger[position]
                counts = _verdict_counts(card)
                if (
                    counts is None or not _settled(card, counts) or card["id"] in pins
                    or not _requirements_closed(card, closed)
                ):
                    protected.add(rnd)
                    break
        return protected

    @staticmethod
    def _marker(rnd: int, cards: list[Mapping[str, Any]]) -> dict[str, Any]:
        intents = []
        for card in cards:
            counts = _verdict_counts(card)
            assert counts is not None  # _rounds keeps only rounds of readable cards
            intents.append(_intent_row(card, counts))
        return {
            "folded_round": rnd,
            "sha256": round_digest(cards),
            "intents": intents,
            "folded": True,
            **rollup_ledger_rows(cards),
        }

    @staticmethod
    def _apply(
        payload: Mapping[str, Any], ledger: list[Any], by_round: dict[int, list[int]],
        markers: Mapping[int, Mapping[str, Any]],
    ) -> dict[str, Any]:
        if not markers:
            return dict(payload)
        first = {by_round[rnd][0]: rnd for rnd in markers}
        dropped = {p for rnd in markers for p in by_round[rnd][1:]}
        rows: list[Any] = []
        for position, item in enumerate(ledger):
            if position in first:
                rows.append(dict(markers[first[position]]))
            elif position not in dropped:
                rows.append(item)
        out: dict[str, Any] = {}
        for key, value in payload.items():
            out[key] = rows if key == _LEDGER_KEY else value
            if key == _INSERT_AFTER:
                out[FOLDED_SUMMARY_KEY] = {"projector": "stable_prefix", "note": _MARKER_NOTE}
        if FOLDED_SUMMARY_KEY not in out:
            out[FOLDED_SUMMARY_KEY] = {"projector": "stable_prefix", "note": _MARKER_NOTE}
        return out

    def project(
        self, payload: Mapping[str, Any], *, current_round: int,
        pinned_ids: Iterable[str] = (), minimal: bool = False,
        threshold_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]:
        """The payload with cached markers applied and, past the threshold, every newly
        eligible round folded in one batch. `payload` is never mutated.

        `minimal` (the one retry after a model refusal) is the sliding window's minimal mode:
        that view is rebuilt from the full payload and leaves the marker cache untouched.
        """
        if minimal:
            return dict(fold_planner_ledger(
                payload, planning_round=current_round, pinned_intent_ids=pinned_ids, minimal=True,
            ))
        ledger = payload.get(_LEDGER_KEY)
        if not isinstance(ledger, list) or FOLDED_SUMMARY_KEY in payload:
            return dict(payload)
        pinned = tuple(pinned_ids)
        by_round = self._rounds(ledger)
        protected = self._protected(payload, ledger, by_round, current_round, pinned)

        def cards(rnd: int) -> list[Mapping[str, Any]]:
            return [ledger[p] for p in by_round[rnd]]

        def applicable() -> dict[int, dict[str, Any]]:
            # A cached marker is never rewritten. It stands in for its round only while the
            # round is unpinned and its cards are the ones it was made from.
            return {
                rnd: marker for rnd, marker in self._folded.items()
                if rnd in by_round and rnd not in protected
                and round_digest(cards(rnd)) == marker["sha256"]
            }

        out = self._apply(payload, ledger, by_round, applicable())
        limit = threshold_bytes if threshold_bytes is not None else self.threshold_bytes
        if limit is None or system_bytes + _size(out) <= limit:
            return out
        for rnd in sorted(by_round):
            if rnd in protected or rnd in self._folded:
                continue
            marker = self._marker(rnd, cards(rnd))
            if _size(marker) < _size(cards(rnd)):
                self._folded[rnd] = marker
        return self._apply(payload, ledger, by_round, applicable())

    def recall(
        self, projected_payload: Mapping[str, Any], full_payload: Mapping[str, Any],
        round_index: int, *, budget_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]:
        """`projected_payload` plus the verified full cards of one folded round.

        Fails closed (`ValueError`) on a round not folded in `projected_payload`, a second
        recall in the same turn, cards whose digest differs from the marker, and a result past
        `budget_bytes`.
        """
        ledger = projected_payload.get(_LEDGER_KEY)
        marker = next(
            (
                row for row in (ledger if isinstance(ledger, list) else ())
                if isinstance(row, Mapping) and row.get("folded_round") == round_index
                and type(row.get("sha256")) is str
            ),
            None,
        )
        if marker is None or RECALLED_KEY in projected_payload:
            raise ValueError("unknown or repeated recall")
        full = full_payload.get(_LEDGER_KEY)
        restored = [
            item for item in (full if isinstance(full, list) else ())
            if isinstance(item, Mapping) and item.get("round") == round_index and _is_card(item)
        ]
        if not restored or round_digest(restored) != marker["sha256"]:
            raise ValueError("recalled round does not match its folded digest")
        result = {
            **projected_payload,
            RECALLED_KEY: {"round": round_index, "cards": [dict(card) for card in restored]},
        }
        if budget_bytes is not None and system_bytes + _size(result) > budget_bytes:
            raise ValueError("recalled round exceeds input budget")
        return result
