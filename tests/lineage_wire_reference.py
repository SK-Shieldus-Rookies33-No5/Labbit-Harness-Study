"""Test-only reference serializer for the intent-lineage planner segment (RFC v6, Wave 1).

A transcription of the key tables of sections 6.1, 6.2 and 6.4, the overlay selection of
section 6.3 and the lineage actions of section 7.1, independent of slice B and slice C. It reads
only verified `LineageRoundInput` objects and explicit inputs (the open required-work set) and
produces plain JSON values; the wire bytes are `json.dumps(value, ensure_ascii=False)`.

Choices the RFC leaves open, fixed here and therefore part of the fixture contract:
- `active_by` lists rule names in ascending order (o1, o2, o3, o4).
- A blocker row's `intent_ids` are the newest contributing IDs first (ledger order).
- Overlay detail cuts add the cut UTF-8 bytes to `detail_omitted_bytes`.
- A rollup row's `end_counts` is ordered by count descending, then end; above 12 keys the
  first 11 stay and the rest are summed under `other`. `fail` and `review` count outcome rows;
  `not_clean`, `skipped` and `redacted` count cards.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from typing import Any

from base_harness.intent_context import (
    BLOCKER_CLASSES,
    BLOCKER_RETRY,
    INTENT_ID,
    MAX_ACCOUNT_ROWS,
    MAX_BLOCKER_ROWS,
    MAX_OPEN_REQUIRED_WORK,
    MAX_OVERLAY_BYTES,
    MAX_OVERLAY_RECORDS,
    MAX_TEST_MATRIX_ROWS,
    TEST_MATRIX_FOLD_ROWS,
    EdgeKind,
    IntentContextRecord,
    LineageRoundInput,
    SkipKind,
    Visibility,
)

GUIDANCE = "@intent_lineage_guidance"
DROP_KEYS = ("o4", "o3", "o1_latest", "o1_older", "o2")
_RANK_KEY = {1: "o4", 2: "o3", 3: "o1_latest", 4: "o1_older", 5: "o2"}
_VERDICT_RANK = {"FAIL": 0, "REVIEW": 1, "PASS": 2}
_RETRYABLE_ENDS = frozenset({"max_steps", "max_tool_calls", "output_truncated", "timeout",
                             "model_error"})
PLAIN_CAP = MAX_TEST_MATRIX_ROWS - TEST_MATRIX_FOLD_ROWS   # 130


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _outcome_row(fact: Any) -> list[str]:
    return [fact.check, fact.verdict, fact.reason_code, fact.assurance_tier, fact.producer_kind]


def card_json(record: IntentContextRecord) -> dict[str, Any]:
    card = record.card
    return {
        "id": card.intent_id, "attempt": card.attempt, "round": card.round_index,
        "profile": card.profile_id, "worker": card.worker_run_id, "label": card.label,
        "subject": card.subject, "end": card.end, "clean": card.clean,
        "vis": card.visibility.value, "skip": card.skip_kind.value,
        "outcomes": [_outcome_row(f) for f in card.outcomes],
        "outcomes_omitted": card.outcomes_omitted,
        "blockers": [[cls, code] for cls, code in card.blockers],
        "blockers_omitted": card.blockers_omitted, "txn": card.txn_count,
        "evidence": card.evidence_count, "discoveries": list(card.discovery_ids),
        "discovery_count": card.discovery_count,
        "parents": [[edge.kind.value, edge.target_id] for edge in card.parents],
        "parents_omitted": card.parents_omitted, "suppressed": card.suppressed,
    }


def overlay_json(record: IntentContextRecord, active_by: Sequence[str]) -> dict[str, Any]:
    card = record.card
    omitted = {item.reference_kind.value: item.count for item in record.pointers_omitted}
    return {
        "id": record.intent_id, "attempt": record.attempt, "round": record.round_index,
        "profile": record.profile_id, "worker": record.worker_run_id,
        "active_by": list(active_by), "end": card.end, "clean": card.clean,
        "vis": record.visibility.value,
        "outcomes": [_outcome_row(f) for f in record.outcomes],
        "outcomes_omitted": record.outcomes_omitted,
        "outcomes_available": record.outcomes_available,
        "pointers": [
            [p.owner_worker_run_id, p.reference_kind.value, p.reference_id]
            for p in record.pointers
        ],
        "pointers_omitted": {
            "transaction": omitted["transaction"], "evidence": omitted["evidence"],
            "discovery": omitted["discovery"],
        },
        "detail_text": record.detail_text, "detail_omitted_bytes": record.detail_omitted_bytes,
        "error_code": record.error_code,
    }


# --------------------------------------------------------------------------- overlay (6.3)


def _candidate(record: IntentContextRecord) -> bool:
    return not record.redacted and record.visibility in (Visibility.SHAREABLE,
                                                          Visibility.NOT_CLEAN)


def _clean_later(records: Sequence[IntentContextRecord], record: IntentContextRecord) -> bool:
    key = (record.round_index, record.entry_seq)
    return any(
        (other.round_index, other.entry_seq) > key and _candidate(other)
        and other.card.subject and other.card.subject == record.card.subject
        and other.profile_id == record.profile_id and other.card.clean
        for other in records
    )


def overlay_rules(
    records: Sequence[IntentContextRecord], planning_round: int, open_intent_ids: frozenset[str],
) -> dict[int, set[str]]:
    """Index of each candidate record -> the rule names that hold."""
    rules: dict[int, set[str]] = {}
    for index, record in enumerate(records):
        if not _candidate(record):
            continue
        held: set[str] = set()
        if record.intent_id in open_intent_ids:
            held.add("o4")
        s = record.round_index
        if (
            (record.card.end in _RETRYABLE_ENDS or record.error_code == "tool_errors")
            and planning_round - s <= 4 and not _clean_later(records, record)
        ):
            held.add("o3")
        if s >= planning_round - 3:
            held.add("o1")
        if held:
            rules[index] = held
    referenced: set[str] = set()
    for index in rules:
        for edge in records[index].edges:
            if edge.kind in (EdgeKind.DEPENDS_ON, EdgeKind.PRIOR_INTENT_REF):
                referenced.add(edge.target_id)
    for target in referenced:
        attempts = [i for i, r in enumerate(records) if r.intent_id == target]
        executed = [i for i in attempts if records[i].card.skip_kind is SkipKind.NONE]
        chosen = executed[0] if executed else (attempts[-1] if attempts else None)
        if chosen is not None and _candidate(records[chosen]):
            rules.setdefault(chosen, set()).add("o2")
    return rules


def rank_of(held: set[str], round_index: int, planning_round: int) -> int:
    if "o4" in held:
        return 1
    if "o3" in held:
        return 2
    if "o1" in held:
        return 3 if round_index == planning_round - 1 else 4
    return 5


def rank_from_wire(item: Mapping[str, Any], planning_round: int) -> int:
    return rank_of(set(item["active_by"]), item["round"], planning_round)


def _cut_detail(item: dict[str, Any], chars: int) -> bool:
    text = item["detail_text"]
    if len(text) <= chars:
        return False
    kept = text[:chars]
    item["detail_omitted_bytes"] += len(text.encode()) - len(kept.encode())
    item["detail_text"] = kept
    return True


def overlay(
    records: Sequence[IntentContextRecord], planning_round: int, open_intent_ids: frozenset[str],
) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    rules = overlay_rules(records, planning_round, open_intent_ids)
    order = sorted(
        rules,
        key=lambda i: (
            rank_of(rules[i], records[i].round_index, planning_round),
            -records[i].round_index, -records[i].entry_seq,
        ),
    )
    omitted = {key: 0 for key in (*DROP_KEYS, "detail_trimmed")}
    kept = order[:MAX_OVERLAY_RECORDS]
    for index in order[MAX_OVERLAY_RECORDS:]:
        omitted[_RANK_KEY[rank_of(rules[index], records[index].round_index, planning_round)]] += 1
    items = {
        i: overlay_json(records[i], sorted(rules[i])) for i in kept
    }

    def size() -> int:
        return len(dumps([items[i] for i in sorted(items)]).encode())

    while items and size() > MAX_OVERLAY_BYTES:
        walk = [i for i in reversed(kept) if i in items]
        for limit in (1200, 0):
            for i in walk:
                if size() <= MAX_OVERLAY_BYTES:
                    break
                if _cut_detail(items[i], limit):
                    omitted["detail_trimmed"] += 1
        if size() <= MAX_OVERLAY_BYTES:
            break
        worst = walk[0]
        del items[worst]
        omitted[_RANK_KEY[rank_of(rules[worst], records[worst].round_index, planning_round)]] += 1
    emitted = [items[i] for i in sorted(items)]
    return emitted, len(emitted) + sum(omitted[k] for k in DROP_KEYS), omitted


# --------------------------------------------------------------------------- registries (6.4)


def lineage_unresolved(
    round_input: LineageRoundInput, required_work: Mapping[str, Sequence[str]],
    open_work: frozenset[str],
) -> dict[str, Any]:
    records = round_input.snapshot.records
    exclusion = round_input.exclusion
    pairs: list[list[Any]] = []
    total = omitted = 0
    for work, ids in required_work.items():
        if work not in open_work:
            continue
        total += 1
        if (
            not INTENT_ID.match(work) or exclusion.excluded(work)
            or len(pairs) >= MAX_OPEN_REQUIRED_WORK
        ):
            omitted += 1
            continue
        pairs.append([work, len(ids)])
    return {
        "incomplete_intent_count": sum(
            1 for r in records if r.card.skip_kind is not SkipKind.NONE or r.error_code
        ),
        "open_required_work": pairs,
        "open_required_work_total": total,
        "open_required_work_omitted": omitted,
    }


def _matrix_rank(row: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        _VERDICT_RANK[row["verdict"]], -row["round"], row["subject"].encode(),
        row["check"].encode(), row["profile"].encode(),
    )


def _group_rank(key: tuple[str, str]) -> tuple[int, bytes]:
    return (_VERDICT_RANK[key[0]], key[1].encode())


def matrix_source_rows(records: Sequence[IntentContextRecord]) -> list[dict[str, Any]]:
    latest: dict[tuple[str, str, str], dict[str, Any]] = {}
    attempts: dict[tuple[str, str, str], set[tuple[int, int]]] = {}
    for record in records:
        if record.redacted:
            continue
        for fact in sorted(record.outcomes, key=lambda f: f.finding_index):
            key = (record.card.subject, fact.check, record.profile_id)
            attempts.setdefault(key, set()).add((record.round_index, record.entry_seq))
            latest[key] = {
                "subject": key[0], "check": key[1], "profile": key[2], "verdict": fact.verdict,
                "reason_code": fact.reason_code, "assurance_tier": fact.assurance_tier,
                "intent_id": record.intent_id, "round": record.round_index,
            }
    rows = []
    for key, row in latest.items():
        rows.append({**row, "attempts": len(attempts[key])})
    return sorted(rows, key=_matrix_rank)


def project_matrix(
    rows: Sequence[Mapping[str, Any]], plain_cap: int = PLAIN_CAP,
    fold_cap: int = TEST_MATRIX_FOLD_ROWS,
) -> tuple[list[dict[str, Any]], int]:
    ranked = sorted(rows, key=_matrix_rank)
    if len(ranked) <= plain_cap + fold_cap:
        return [dict(row) for row in ranked], 0
    plain = [dict(row) for row in ranked[:plain_cap]]
    groups: dict[tuple[str, str], int] = {}
    for row in ranked[plain_cap:]:
        key = (row["verdict"], row["profile"])
        groups[key] = groups.get(key, 0) + 1
    ordered = sorted(groups, key=_group_rank)
    folds = [
        {"fold": True, "verdict": v, "profile": p, "count": groups[(v, p)]}
        for v, p in ordered[:fold_cap]
    ]
    omitted = sum(groups[key] for key in ordered[fold_cap:])
    return plain + folds, omitted


def refold_matrix(
    rows: Sequence[Mapping[str, Any]], omitted: int, plain_cap: int, fold_cap: int,
) -> tuple[list[dict[str, Any]], int]:
    plain = [dict(r) for r in rows if not r.get("fold")]
    folds = {(r["verdict"], r["profile"]): dict(r) for r in rows if r.get("fold")}
    plain.sort(key=_matrix_rank)
    while len(plain) > plain_cap:
        row = plain.pop()
        key = (row["verdict"], row["profile"])
        fold = folds.setdefault(
            key, {"fold": True, "verdict": key[0], "profile": key[1], "count": 0},
        )
        fold["count"] += 1
    ordered = sorted(folds, key=_group_rank)
    for key in ordered[fold_cap:]:
        omitted += folds[key]["count"]
    return plain + [folds[key] for key in ordered[:fold_cap]], omitted


def blocker_registry(records: Sequence[IntentContextRecord]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], list[IntentContextRecord]] = {}
    for record in records:
        if record.redacted or record.visibility is Visibility.PRIVATE_DOCUMENT:
            continue
        for cls, code in dict.fromkeys(record.card.blockers):
            groups.setdefault((record.card.subject, cls, code), []).append(record)
    rows = []
    for (scope, cls, code), members in groups.items():
        newest = sorted(members, key=lambda r: (r.round_index, r.entry_seq), reverse=True)
        rows.append({
            "scope": scope, "class": cls, "code": code, "count": len(members),
            "first_round": min(r.round_index for r in members),
            "last_round": max(r.round_index for r in members),
            "intent_ids": [r.intent_id for r in newest[:3]], "retry": BLOCKER_RETRY[cls],
        })
    rows.sort(key=lambda row: (
        -row["last_round"], BLOCKER_CLASSES.index(row["class"]), row["code"].encode(),
        row["scope"].encode(),
    ))
    return rows


def pinned_facts(round_input: LineageRoundInput, *, decide: bool) -> dict[str, Any]:
    records = round_input.snapshot.records
    available = round_input.assurance_policy_present
    out: dict[str, Any] = {}
    if decide:
        accounts = round_input.accounts
        rows = [] if accounts is None else [
            {"origin": r.origin, "account": r.account, "state": r.state}
            for r in accounts.rows[:MAX_ACCOUNT_ROWS]
        ]
        out.update({
            "accounts_available": accounts is not None, "accounts": rows,
            "accounts_total": 0 if accounts is None else accounts.total,
            "accounts_omitted_count": 0 if accounts is None else accounts.omitted_count,
        })
    if available:
        source = matrix_source_rows(records)
        matrix, matrix_omitted = project_matrix(source)
        blockers = blocker_registry(records)
    else:
        source, matrix, matrix_omitted, blockers = [], [], 0, []
    out.update({
        "test_matrix_available": available, "test_matrix": matrix,
        "test_matrix_total": len(source), "test_matrix_omitted_count": matrix_omitted,
        "blockers_available": available, "blockers": blockers[:MAX_BLOCKER_ROWS],
        "blockers_total": len(blockers),
        "blockers_omitted_count": max(0, len(blockers) - MAX_BLOCKER_ROWS),
    })
    return out


def segment(
    round_input: LineageRoundInput, *, decide: bool,
    required_work: Mapping[str, Sequence[str]] | None = None,
    open_work: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """The nine-key lineage segment for one verified round input."""
    required = dict(required_work or {})
    records = round_input.snapshot.records
    open_ids = frozenset(i for work in open_work for i in required.get(work, ()))
    items, total, omitted = overlay(records, round_input.round_index, open_ids)
    return {
        "intent_lineage_guidance": GUIDANCE,
        "intent_ledger_schema": 1,
        "intent_ledger": [card_json(r) for r in records],
        "intent_ledger_total": len(records),
        "lineage_unresolved": lineage_unresolved(round_input, required, open_work),
        "pinned_facts": pinned_facts(round_input, decide=decide),
        "active_intent_contexts": items,
        "active_intent_contexts_total": total,
        "active_intent_contexts_omitted": omitted,
    }


# Iteration 2 amendment of section 6.1, transcribed from the design text (mythos Iteration 1
# design, section 5 row 2), not from production: these static domain-guidance keys, when present
# in the legacy payload, leave their tail position and sit in this order right before
# `intent_lineage_guidance`.
HOISTED_GUIDANCE = ("bola_guidance", "xss_guidance", "sqli_guidance", "file_download_guidance",
                    "oracle_guidance", "login_guidance")


def splice_payload(
    legacy: Mapping[str, Any], lineage_segment: Mapping[str, Any], *, hoist: bool = True,
) -> dict[str, Any]:
    """Section 6.1 as a JSON value: replace prior_summaries at its position; drop
    executed_intent_ids and prior_summaries_guidance; every other key keeps its value (copied)
    and position. With `hoist` (the Iteration 2 amendment, the current wire), the present
    `HOISTED_GUIDANCE` keys move to just before the segment. Neither prior_decisions scrubbing
    nor the decide-payload folds of Iteration 2 are modelled here."""
    out: dict[str, Any] = {}
    for key, value in legacy.items():
        if key == "prior_summaries":
            if hoist:
                for name in HOISTED_GUIDANCE:
                    if name in legacy:
                        out[name] = copy.deepcopy(legacy[name])
            out.update(copy.deepcopy(dict(lineage_segment)))
        elif key in ("executed_intent_ids", "prior_summaries_guidance") or (
                hoist and key in HOISTED_GUIDANCE):
            continue
        else:
            out[key] = copy.deepcopy(value)
    return out


def splice(legacy_user: str, lineage_segment: Mapping[str, Any], *, hoist: bool = False) -> str:
    """`splice_payload` over serialized legacy bytes. The default (`hoist=False`) is the Wave 1
    key order that the committed `expected_user` fixtures recorded and `compute_fixtures`
    must keep reproducing; pass `hoist=True` for the Iteration 2 wire order."""
    return dumps(splice_payload(json.loads(legacy_user), lineage_segment, hoist=hoist))


# --------------------------------------------------------------------------- identities (6.2)


def check_identities(seg: Mapping[str, Any]) -> None:
    """The kept + folded + omitted = total identities of section 6.2 (raises AssertionError)."""
    ledger = seg["intent_ledger"]
    cards = sum(1 for item in ledger if not item.get("rollup"))
    rolled = sum(item["count"] for item in ledger if item.get("rollup"))
    assert cards + rolled == seg["intent_ledger_total"]
    for item in ledger:
        if item.get("rollup"):
            assert sum(item["end_counts"].values()) == item["count"]
            assert len(item["end_counts"]) <= 12
    omitted = seg["active_intent_contexts_omitted"]
    assert len(seg["active_intent_contexts"]) + sum(omitted[k] for k in DROP_KEYS) == seg[
        "active_intent_contexts_total"
    ]
    unresolved = seg["lineage_unresolved"]
    assert len(unresolved["open_required_work"]) + unresolved["open_required_work_omitted"] == (
        unresolved["open_required_work_total"]
    )
    facts = seg["pinned_facts"]
    if "accounts" in facts:
        assert len(facts["accounts"]) + facts["accounts_omitted_count"] == facts["accounts_total"]
    matrix = facts["test_matrix"]
    assert len(matrix) <= MAX_TEST_MATRIX_ROWS
    plain = sum(1 for row in matrix if not row.get("fold"))
    folded = sum(row["count"] for row in matrix if row.get("fold"))
    assert plain + folded + facts["test_matrix_omitted_count"] == facts["test_matrix_total"]
    assert len(facts["blockers"]) + facts["blockers_omitted_count"] == facts["blockers_total"]


# --------------------------------------------------------------------------- compaction (7.1)


def _rollup(items: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Merge cards and rollup rows (in ledger order) into one rollup row."""
    rounds: list[int] = []
    ends: dict[str, int] = {}
    totals = {"count": 0, "fail": 0, "review": 0, "not_clean": 0, "skipped": 0, "redacted": 0}
    for item in items:
        if item.get("rollup"):
            rounds += item["rounds"]
            for end, count in item["end_counts"].items():
                ends[end] = ends.get(end, 0) + count
            for key in totals:
                totals[key] += item[key]
            continue
        rounds.append(item["round"])
        ends[item["end"]] = ends.get(item["end"], 0) + 1
        totals["count"] += 1
        totals["fail"] += sum(1 for row in item["outcomes"] if row[1] == "FAIL")
        totals["review"] += sum(1 for row in item["outcomes"] if row[1] == "REVIEW")
        totals["not_clean"] += item["vis"] == "not_clean"
        totals["skipped"] += item["skip"] != ""
        totals["redacted"] += item["end"] == "redacted"
    # One overflow bucket, reserved: a prior rollup's "other" is accumulated exactly once and
    # never ranks among the named keys, so repeated folds conserve sum(end_counts) == count.
    other = ends.pop("other", 0)
    ordered = sorted(ends.items(), key=lambda pair: (-pair[1], pair[0]))
    if len(ordered) + (1 if other else 0) > 12:
        other += sum(count for _, count in ordered[11:])
        ordered = ordered[:11]
    if other:
        ordered.append(("other", other))
    return {
        "rollup": True, "rounds": [min(rounds), max(rounds)], "count": totals["count"],
        "end_counts": dict(ordered), "fail": totals["fail"], "review": totals["review"],
        "not_clean": totals["not_clean"], "skipped": totals["skipped"],
        "redacted": totals["redacted"],
    }


def step_overlay_trim(seg: dict[str, Any], planning_round: int, *, aggressive: bool = False):
    out = copy.deepcopy(seg)
    limit = 256 if aggressive else 768
    for item in out["active_intent_contexts"]:
        if item["round"] != planning_round - 1 and _cut_detail(item, limit):
            out["active_intent_contexts_omitted"]["detail_trimmed"] += 1
    return out


def step_overlay_window(seg: dict[str, Any], planning_round: int):
    out = copy.deepcopy(seg)
    for rank in (5, 4):
        kept = []
        for item in out["active_intent_contexts"]:
            if rank_from_wire(item, planning_round) == rank:
                out["active_intent_contexts_omitted"][_RANK_KEY[rank]] += 1
            else:
                kept.append(item)
        out["active_intent_contexts"] = kept
    return out


def _registry_tail(facts: dict[str, Any]) -> None:
    rows, omitted = facts["test_matrix"], facts["test_matrix_omitted_count"]
    for plain_cap, fold_cap in ((60, 20), (40, 20)):
        rows, omitted = refold_matrix(rows, omitted, plain_cap, fold_cap)
    facts["test_matrix"], facts["test_matrix_omitted_count"] = rows, omitted
    dropped = facts["blockers"][10:]
    facts["blockers"] = facts["blockers"][:10]
    facts["blockers_omitted_count"] += len(dropped)


def step_registry_tail(seg: dict[str, Any]):
    out = copy.deepcopy(seg)
    _registry_tail(out["pinned_facts"])
    return out


def step_ledger_rollup(seg: dict[str, Any]):
    out = copy.deepcopy(seg)
    ledger = out["intent_ledger"]
    rollups = [item for item in ledger if item.get("rollup")]
    cards = [item for item in ledger if not item.get("rollup")]
    older = len(cards) - 32
    chunks = max(0, older // 32)
    new_rollups = [_rollup(cards[k * 32:(k + 1) * 32]) for k in range(chunks)]
    out["intent_ledger"] = rollups + new_rollups + cards[chunks * 32:]
    return out


def step_hard_bound(seg: dict[str, Any], planning_round: int):
    out = copy.deepcopy(seg)
    ledger = out["intent_ledger"]
    cards = [item for item in ledger if not item.get("rollup")]
    merged = [item for item in ledger if item.get("rollup")] + cards[:-12]
    out["intent_ledger"] = ([_rollup(merged)] if merged else []) + cards[-12:]
    items = out["active_intent_contexts"]
    omitted = out["active_intent_contexts_omitted"]
    order = sorted(
        range(len(items)),
        key=lambda i: (rank_from_wire(items[i], planning_round), -items[i]["round"], -i),
    )
    keep = []
    for i in order:
        rank = rank_from_wire(items[i], planning_round)
        if rank > 3 or len(keep) >= 6:
            omitted[_RANK_KEY[rank]] += 1
        else:
            keep.append(i)
    out["active_intent_contexts"] = [items[i] for i in sorted(keep)]
    for item in out["active_intent_contexts"]:
        if _cut_detail(item, 400):
            omitted["detail_trimmed"] += 1
    _registry_tail(out["pinned_facts"])
    return out


def lineage_ladder(seg: dict[str, Any], planning_round: int) -> list[tuple[str, dict[str, Any]]]:
    """The lineage-owned actions of section 7.1 in ladder order, cumulatively. The existing steps
    (2, 3, 4, 7) act on legacy keys only and are not part of these fixtures."""
    steps = []
    current = step_overlay_trim(seg, planning_round)
    steps.append(("step1", current))
    current = step_overlay_window(current, planning_round)
    steps.append(("step5", current))
    current = step_registry_tail(current)
    steps.append(("step6", current))
    current = step_ledger_rollup(current)
    steps.append(("step8", current))
    current = step_hard_bound(current, planning_round)
    steps.append(("step9", current))
    return steps
