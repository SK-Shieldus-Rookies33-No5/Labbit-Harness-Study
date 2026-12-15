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

import copy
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
_FINDINGS_KEY = "findings"
_DECISIONS_KEY = "prior_decisions"
_ASSETS_KEY = "discovered_assets"
_INSERT_AFTER = "intent_ledger_total"
_CLOSED_STATUSES = frozenset({"satisfied", "closed", "done", "met"})
_ASSETS_PROTECT_RECENT = 48
_FINDINGS_TARGET_SAMPLE = 8
_ASSETS_BATCH_SAMPLE = 5
_OVERVIEW_KEY = "lineage_working_overview"
_FOCUS_KEY = "lineage_working_focus"
_DEFAULT_OVERVIEW_MAX_BYTES = 8192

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


def _elements_size(rows: list[Any]) -> int:
    """UTF-8 bytes `rows` occupy inside a serialized list: each element plus the `", "`
    separators between them, without the brackets a standalone list would add."""
    return sum(_size(row) for row in rows) + 2 * max(len(rows) - 1, 0)


def _require_bytes(
    name: str, value: Any, *, optional: bool = False, positive: bool = False,
) -> None:
    """Fail closed on a byte count that is not a (non-negative, or positive) integer."""
    if optional and value is None:
        return
    if type(value) is not int or value < (1 if positive else 0):
        kind = "positive" if positive else "non-negative"
        raise ValueError(f"{name} must be a {kind} integer")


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
        _require_bytes("threshold_bytes", threshold_bytes, optional=True, positive=True)
        _require_bytes("system_bytes", system_bytes)
        # The window folds on every round; the byte threshold does not apply to it.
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
    still_open: set[str] = set()
    for key, value in rows:
        status = value.get("status") if isinstance(value, Mapping) else value
        if type(key) is str:
            (closed if status in _CLOSED_STATUSES else still_open).add(key)
    # A requirement with any row that is not closed (conflicting rows) stays open.
    return closed - still_open


def _requirements_closed(card: Mapping[str, Any], closed: set[str]) -> bool:
    linked = card.get("requirement_ids")
    if linked is None:
        return True
    if not isinstance(linked, list):
        return False  # unreadable links: keep the round
    return all(type(i) is str and i in closed for i in linked)


def _rollup_span(item: Mapping[str, Any]) -> range | None:
    """The rounds a row with a `rounds` key (a rollup row or a marker) stands for; None for a
    row without one that is not a rollup row. A `rounds` that is not an `[lo, hi]` pair of
    integers, lo <= hi, raises, and so does a rollup row without `rounds` (unknown coverage)."""
    if "rounds" not in item:
        if item.get("rollup") is True:
            raise ValueError("ledger row holds unreadable rounds")
        return None
    span = item["rounds"]
    if (
        not isinstance(span, list) or len(span) != 2
        or any(type(r) is not int for r in span) or span[0] > span[1]
    ):
        raise ValueError("ledger row holds unreadable rounds")
    return range(span[0], span[1] + 1)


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
        fold_final_reviews: bool = False,
        fold_history_sections: bool = False,
        attach_lineage_overview: bool = False,
        overview_max_bytes: int = _DEFAULT_OVERVIEW_MAX_BYTES,
        attach_lineage_focus: bool = False,
        focus_max_bytes: int = _DEFAULT_OVERVIEW_MAX_BYTES,
    ) -> None:
        _require_bytes("threshold_bytes", threshold_bytes, optional=True, positive=True)
        _require_bytes("overview_max_bytes", overview_max_bytes, positive=True)
        _require_bytes("focus_max_bytes", focus_max_bytes, positive=True)
        if type(protect_recent_rounds) is not int or protect_recent_rounds < 0:
            raise ValueError("protect_recent_rounds must be a non-negative integer")
        self.threshold_bytes = threshold_bytes
        self.protect_recent_rounds = protect_recent_rounds
        self.fold_final_reviews = bool(fold_final_reviews)
        self.fold_history_sections = bool(fold_history_sections)
        self.attach_lineage_overview = bool(attach_lineage_overview)
        self.overview_max_bytes = overview_max_bytes
        self.attach_lineage_focus = bool(attach_lineage_focus)
        self.focus_max_bytes = focus_max_bytes
        self._folded: dict[int, dict[str, Any]] = {}
        self._folded_findings: dict[int, dict[str, Any]] = {}
        self._folded_decisions: dict[int, dict[str, Any]] = {}
        self._folded_asset_batches: list[tuple[int, int, dict[str, Any]]] = []
        # One recall per planner turn: the round of the latest `project` call and whether a
        # recall already succeeded for it.
        self._turn_round: int | None = None
        self._recalled = False

    @property
    def folded(self) -> Mapping[int, Mapping[str, Any]]:
        """A deep copy of the marker cache: callers cannot reach the cached markers."""
        return copy.deepcopy(self._folded)

    @staticmethod
    def _rounds(ledger: list[Any]) -> dict[int, list[int]]:
        """Ledger positions by round, for the rounds whose every item is a readable card (a
        round that also holds a compact row, an unreadable card or a row whose `rounds` span
        covers it is never folded; an unreadable `rounds` span folds nothing)."""
        by_round: dict[int, list[int]] = {}
        mixed: set[int] = set()
        for position, item in enumerate(ledger):
            if not isinstance(item, Mapping):
                continue
            try:
                span = _rollup_span(item)
            except ValueError:
                return {}
            if span is not None:
                mixed.update(span)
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
                settled = (
                    counts is not None
                    and (
                        _settled(card, counts)
                        or (
                            self.fold_final_reviews
                            and card.get("clean") is True
                            and card.get("vis") == "shareable"
                            and card.get("skip") == ""
                            and not card.get("blockers")
                            and not card.get("blockers_omitted")
                            and not card.get("outcomes_omitted")
                        )
                    )
                )
                if (
                    not settled or card["id"] in pins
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
                rows.append(copy.deepcopy(markers[first[position]]))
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

    @staticmethod
    def _intent_to_round(markers: Mapping[int, Mapping[str, Any]]) -> dict[str, int]:
        mapping: dict[str, int] = {}
        for rnd, marker in markers.items():
            intents = marker.get("intents")
            if not isinstance(intents, list):
                continue
            for item in intents:
                if isinstance(item, Mapping):
                    intent_id = item.get("id")
                    if isinstance(intent_id, str) and intent_id:
                        mapping[intent_id] = rnd
        return mapping

    @staticmethod
    def _foldable_findings_by_round(
        findings: list[Any], intent_to_round: Mapping[str, int],
    ) -> dict[int, list[int]]:
        by_round: dict[int, list[int]] = {}
        for pos, item in enumerate(findings):
            if not isinstance(item, Mapping):
                continue
            if "folded_findings_round" in item or item.get("verdict") == "FAIL":
                continue
            iid = item.get("intent_id")
            sid = item.get("source_intent_id")
            ids = [v for v in (iid, sid) if isinstance(v, str) and v]
            if not ids:
                continue
            if len(ids) == 2 and ids[0] != ids[1]:
                # Sharing a round does not resolve conflicting ownership.
                continue
            owner_id = ids[0]
            if owner_id not in intent_to_round:
                continue
            by_round.setdefault(intent_to_round[owner_id], []).append(pos)
        return by_round

    @staticmethod
    def _findings_marker(rnd: int, rows: list[Mapping[str, Any]]) -> dict[str, Any]:
        verdicts: dict[str, int] = {}
        checks: dict[str, int] = {}
        targets_sample: list[str] = []
        seen_targets: set[str] = set()
        owner_ids: set[str] = set()
        for row in rows:
            verdict = row.get("verdict")
            vkey = str(verdict) if verdict is not None else "UNKNOWN"
            verdicts[vkey] = verdicts.get(vkey, 0) + 1
            check = row.get("check") or row.get("vulnerability_id")
            if isinstance(check, str) and check:
                checks[check] = checks.get(check, 0) + 1
            target = row.get("target")
            if (
                isinstance(target, str) and target
                and target not in seen_targets
                and len(targets_sample) < _FINDINGS_TARGET_SAMPLE
            ):
                seen_targets.add(target)
                targets_sample.append(target)
            owner = row.get("intent_id") or row.get("source_intent_id")
            if isinstance(owner, str) and owner:
                owner_ids.add(owner)
        return {
            "folded_findings_round": rnd,
            "sha256": round_digest(rows),
            "count": len(rows),
            "verdicts": dict(sorted(verdicts.items())),
            "checks": dict(sorted(checks.items())),
            "targets_sample": targets_sample,
            "intent_ids": sorted(owner_ids),
        }

    @staticmethod
    def _decision_marker(rnd: int, decision: Mapping[str, Any]) -> dict[str, Any]:
        intent_ids = decision.get("intent_ids")
        ids = [i for i in intent_ids if isinstance(i, str)] if isinstance(intent_ids, list) else []
        return {
            "folded_decision_round": rnd,
            "round_index": rnd,
            "action": decision.get("action"),
            "intent_ids": ids,
            "sha256": round_digest([decision]),
        }

    @staticmethod
    def _assets_batch_marker(
        batch_index: int, start: int, end: int, items: list[Any],
    ) -> dict[str, Any]:
        sample = [item for item in items[:_ASSETS_BATCH_SAMPLE] if isinstance(item, str)]
        return {
            "folded_assets_batch": batch_index,
            "range": [start, end],
            "count": end - start,
            "sha256": hashlib.sha256(canonical_json(items).encode("utf-8")).hexdigest(),
            "sample": sample,
        }

    def _apply_history_sections(
        self, out: dict[str, Any], active_markers: Mapping[int, Mapping[str, Any]],
    ) -> dict[str, Any]:
        if not self.fold_history_sections:
            return out
        # 1. Findings: replace cached folded rounds' non-FAIL findings with immutable markers.
        findings = out.get(_FINDINGS_KEY)
        if isinstance(findings, list) and self._folded_findings and active_markers:
            intent_to_round = self._intent_to_round(active_markers)
            by_round = self._foldable_findings_by_round(findings, intent_to_round)
            applicable_f: dict[int, dict[str, Any]] = {}
            for rnd, marker in self._folded_findings.items():
                positions = by_round.get(rnd)
                if not positions or rnd not in active_markers:
                    continue
                rows = [findings[p] for p in positions]
                if round_digest(rows) == marker["sha256"]:
                    applicable_f[rnd] = marker
            if applicable_f:
                first_pos = {by_round[rnd][0]: rnd for rnd in applicable_f}
                dropped_pos = {p for rnd in applicable_f for p in by_round[rnd][1:]}
                new_findings: list[Any] = []
                for pos, item in enumerate(findings):
                    if pos in first_pos:
                        new_findings.append(copy.deepcopy(applicable_f[first_pos[pos]]))
                    elif pos not in dropped_pos:
                        new_findings.append(item)
                out[_FINDINGS_KEY] = new_findings

        # 2. Prior decisions: replace cached folded rounds' decisions with immutable markers.
        decisions = out.get(_DECISIONS_KEY)
        if isinstance(decisions, list) and self._folded_decisions and active_markers:
            changed = False
            new_decisions: list[Any] = []
            for item in decisions:
                if (
                    isinstance(item, Mapping)
                    and "folded_decision_round" not in item
                    and type(item.get("round_index")) is int
                ):
                    rnd = item["round_index"]
                    marker = self._folded_decisions.get(rnd)
                    if (
                        marker is not None
                        and rnd in active_markers
                        and round_digest([item]) == marker["sha256"]
                    ):
                        new_decisions.append(copy.deepcopy(marker))
                        changed = True
                        continue
                new_decisions.append(item)
            if changed:
                out[_DECISIONS_KEY] = new_decisions

        # 3. Discovered assets: apply cached immutable prefix batches sequentially.
        assets = out.get(_ASSETS_KEY)
        if isinstance(assets, list) and self._folded_asset_batches:
            applied_markers: list[Any] = []
            covered = 0
            for start, end, marker in self._folded_asset_batches:
                if start != covered or end > len(assets):
                    break
                slice_digest = hashlib.sha256(
                    canonical_json(assets[start:end]).encode("utf-8")
                ).hexdigest()
                if slice_digest != marker["sha256"]:
                    break
                applied_markers.append(copy.deepcopy(marker))
                covered = end
            if applied_markers:
                out[_ASSETS_KEY] = applied_markers + assets[covered:]

        return out

    def _fold_history_sections_once(
        self, payload: Mapping[str, Any], active_markers: Mapping[int, Mapping[str, Any]],
    ) -> None:
        if not self.fold_history_sections:
            return
        findings = payload.get(_FINDINGS_KEY)
        if isinstance(findings, list) and active_markers:
            intent_to_round = self._intent_to_round(active_markers)
            by_round = self._foldable_findings_by_round(findings, intent_to_round)
            for rnd in sorted(by_round):
                if rnd in self._folded_findings:
                    continue
                rows = [findings[p] for p in by_round[rnd]]
                marker = self._findings_marker(rnd, rows)
                if _size(marker) < _elements_size(rows):
                    self._folded_findings[rnd] = marker

        decisions = payload.get(_DECISIONS_KEY)
        if isinstance(decisions, list) and active_markers:
            for item in decisions:
                if (
                    isinstance(item, Mapping)
                    and "folded_decision_round" not in item
                    and type(item.get("round_index")) is int
                ):
                    rnd = item["round_index"]
                    if rnd in active_markers and rnd not in self._folded_decisions:
                        marker = self._decision_marker(rnd, item)
                        if _size(marker) < _size(item):
                            self._folded_decisions[rnd] = marker

        assets = payload.get(_ASSETS_KEY)
        if isinstance(assets, list):
            covered = 0
            for start, end, marker in self._folded_asset_batches:
                if start != covered or end > len(assets):
                    return
                slice_digest = hashlib.sha256(
                    canonical_json(assets[start:end]).encode("utf-8")
                ).hexdigest()
                if slice_digest != marker["sha256"]:
                    return
                covered = end
            cutoff = len(assets) - _ASSETS_PROTECT_RECENT
            if cutoff > covered:
                batch_items = assets[covered:cutoff]
                marker = self._assets_batch_marker(
                    len(self._folded_asset_batches), covered, cutoff, batch_items,
                )
                if _size(marker) < _elements_size(batch_items):
                    self._folded_asset_batches.append((covered, cutoff, marker))

    def _attach_overview(
        self,
        out: dict[str, Any],
        *,
        limit: int | None = None,
        system_bytes: int = 0,
    ) -> dict[str, Any]:
        if not self.attach_lineage_overview or _OVERVIEW_KEY in out:
            return out
        from base_harness.lineage_pkg_bridge import build_planner_overview

        max_bytes = self.overview_max_bytes
        if limit is not None:
            key_overhead = len(f', "{_OVERVIEW_KEY}": '.encode())
            remaining = limit - (system_bytes + _size(out)) - key_overhead
            if remaining < 128:
                return out
            max_bytes = min(max_bytes, remaining)
        overview = build_planner_overview(out, max_bytes=max_bytes)
        if overview is None:
            return out
        candidate = {**out, _OVERVIEW_KEY: overview}
        if limit is not None and system_bytes + _size(candidate) > limit:
            return out
        return candidate

    def _attach_focus(
        self,
        out: dict[str, Any],
        *,
        limit: int | None = None,
        system_bytes: int = 0,
    ) -> dict[str, Any]:
        if not self.attach_lineage_focus or _FOCUS_KEY in out:
            return out
        from base_harness.lineage_pkg_bridge import build_planner_focus

        max_bytes = self.focus_max_bytes
        if limit is not None:
            key_overhead = len(f', "{_FOCUS_KEY}": '.encode())
            remaining = limit - (system_bytes + _size(out)) - key_overhead
            if remaining < 128:
                return out
            max_bytes = min(max_bytes, remaining)
        focus = build_planner_focus(out, max_bytes=max_bytes, snapshot_last=True)
        if focus is None:
            return out
        candidate = {**out, _FOCUS_KEY: focus}
        if limit is not None and system_bytes + _size(candidate) > limit:
            return out
        return candidate

    def _attach_lineage_views(
        self,
        out: dict[str, Any],
        *,
        limit: int | None = None,
        system_bytes: int = 0,
    ) -> dict[str, Any]:
        out = self._attach_overview(out, limit=limit, system_bytes=system_bytes)
        return self._attach_focus(out, limit=limit, system_bytes=system_bytes)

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
        _require_bytes("threshold_bytes", threshold_bytes, optional=True, positive=True)
        _require_bytes("system_bytes", system_bytes)
        if current_round != self._turn_round:
            self._turn_round, self._recalled = current_round, False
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

        # H87 (7e0c6fa): reuse canonical round digests within one projection pass.
        digests: dict[int, str] = {}

        def digest_of(rnd: int) -> str:
            cached = digests.get(rnd)
            if cached is None:
                cached = round_digest(cards(rnd))
                digests[rnd] = cached
            return cached

        def applicable() -> dict[int, dict[str, Any]]:
            # A cached marker is never rewritten. It stands in for its round only while the
            # round is unpinned and its cards are the ones it was made from.
            return {
                rnd: marker for rnd, marker in self._folded.items()
                if rnd in by_round and rnd not in protected
                and digest_of(rnd) == marker["sha256"]
            }

        active = applicable()
        out = self._apply(payload, ledger, by_round, active)
        out = self._apply_history_sections(out, active)
        limit = threshold_bytes if threshold_bytes is not None else self.threshold_bytes
        if limit is None or system_bytes + _size(out) <= limit:
            return self._attach_lineage_views(out, limit=limit, system_bytes=system_bytes)
        for rnd in sorted(by_round):
            if rnd in protected or rnd in self._folded:
                continue
            marker = self._marker(rnd, cards(rnd))
            # Strictly smaller than the bytes the cards take inside the serialized ledger.
            if _size(marker) < _elements_size(cards(rnd)):
                self._folded[rnd] = marker
        active = applicable()
        self._fold_history_sections_once(payload, active)
        out = self._apply(payload, ledger, by_round, active)
        out = self._apply_history_sections(out, active)
        return self._attach_lineage_views(out, limit=limit, system_bytes=system_bytes)

    def recall(
        self, projected_payload: Mapping[str, Any], full_payload: Mapping[str, Any],
        round_index: int, *, budget_bytes: int | None = None, system_bytes: int = 0,
    ) -> dict[str, Any]:
        """`projected_payload` plus the verified full cards of one folded round.

        Fails closed (`ValueError`) on a round not folded in `projected_payload`, a second
        recall in the same turn (the projector's own turn, so also from an unchained earlier
        view), a round of `full_payload` holding a row that is not a readable card, cards whose
        rebuilt marker differs from the shown one or from the cached one, and a result past
        `budget_bytes`. Nothing is truncated; the restored cards are copies.
        """
        _require_bytes("budget_bytes", budget_bytes, optional=True)
        _require_bytes("system_bytes", system_bytes)
        if type(round_index) is not int:
            raise ValueError("round_index must be an integer")
        ledger = projected_payload.get(_LEDGER_KEY)
        marker = next(
            (
                row for row in (ledger if isinstance(ledger, list) else ())
                if isinstance(row, Mapping) and row.get("folded_round") == round_index
                and type(row.get("folded_round")) is int and type(row.get("sha256")) is str
            ),
            None,
        )
        if marker is None or RECALLED_KEY in projected_payload or self._recalled:
            raise ValueError("unknown or repeated recall")
        full = full_payload.get(_LEDGER_KEY)
        if not isinstance(full, list):
            raise ValueError("recalled round does not match its folded digest")
        restored: list[Mapping[str, Any]] = []
        for item in full:
            if not isinstance(item, Mapping):
                continue
            span = _rollup_span(item)
            if span is not None and round_index in span:
                # A rollup row (or a marker) covering the round: its cards are not all here.
                raise ValueError("recalled round is covered by a rollup row")
            if item.get("folded_round") == round_index or (
                item.get("round") == round_index and type(item.get("round")) is int
            ):
                # Every row of the round is hashed; one that is not a readable card fails.
                if not _is_card(item) or _verdict_counts(item) is None:
                    raise ValueError("recalled round holds an unreadable row")
                restored.append(item)
        if not restored:
            raise ValueError("recalled round does not match its folded digest")
        rebuilt = self._marker(round_index, restored)
        cached = self._folded.get(round_index)
        if canonical_json(rebuilt) != canonical_json(marker) or (
            cached is not None and canonical_json(cached) != canonical_json(rebuilt)
        ):
            raise ValueError("recalled round does not match its folded digest")
        result = {
            **projected_payload,
            RECALLED_KEY: {"round": round_index, "cards": copy.deepcopy(restored)},
        }
        if budget_bytes is not None and system_bytes + _size(result) > budget_bytes:
            raise ValueError("recalled round exceeds input budget")
        self._recalled = True
        return result
