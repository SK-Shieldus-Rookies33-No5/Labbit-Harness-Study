"""Planner payload of intent-lineage mode (RFC v6, section 6; Wave 2 slice B).

The production `protocols.PayloadBuilder`. Every function here is a pure function of its arguments:
the legacy payload the planner already built, one verified `LineageRoundInput` with its
`LineageHandoff`, the expected run, round and policy, and the open required-work mapping that
slice A computes with `_required_work_status`. Nothing here reads a store, the auth state,
`state.incomplete_work` or a clock.

The lineage transform is an order-preserving splice (section 6.1): `prior_summaries` is replaced
at its position by the nine-key lineage segment, `executed_intent_ids` and
`prior_summaries_guidance` are removed, and every other key keeps its value and position, so
`intent_ledger` is preceded only by run-invariant keys (I9).

Also owned by this slice (section 6.6): the lineage prompt names, the `pentest_oracle` card
override and the lineage variant of the decision retry sentence.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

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
    MAX_WIRE_INT,
    SCHEMA_VERSION,
    TEST_MATRIX_FOLD_ROWS,
    EdgeKind,
    ExclusionState,
    IntentContextRecord,
    LineageContractError,
    LineageHandoff,
    LineageRoundInput,
    ReferenceKind,
    SkipKind,
    Visibility,
    require_round_input,
)
from base_harness.retry_requests import RetryLedger, retry_projection, sweep_marker
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_LEGACY,
    CONTEXT_MODE_PI_COMPACTION,
    CONTEXT_MODES,
)

if TYPE_CHECKING:  # protocols imports nothing from here; annotation only.
    from base_harness.protocols import RequirementTracker

__all__ = [
    "INTENT_LINEAGE_GUIDANCE_PROMPT",
    "LINEAGE_SEGMENT_KEYS",
    "LineagePayloadBuilder",
    "apply_profile_card_overrides",
    "decision_retry_id_sentence",
    "decide_segment",
    "finalize_segment",
    "lineage_profile_card_overrides",
    "lineage_prompt_names",
    "splice_lineage_segment",
]

# --------------------------------------------------------------------------- prompts (6.6)

INTENT_LINEAGE_GUIDANCE_PROMPT = "planner/intent_lineage_guidance.md"

_LEGACY_PROMPTS: tuple[str, ...] = (
    "planner/iterative_system.md",
    "planner/required_work_terminal.md",
    "planner/oracle_guidance.md",
    "planner/sqli_guidance.md",
)
_LINEAGE_PROMPTS: Mapping[str, str] = {
    "planner/iterative_system.md": "planner/iterative_system_lineage.md",
    "planner/required_work_terminal.md": "planner/required_work_terminal_lineage.md",
    "planner/oracle_guidance.md": "planner/oracle_guidance_lineage.md",
    "planner/sqli_guidance.md": "planner/sqli_guidance_lineage.md",
}

_ORACLE_PREREQUISITES_LINEAGE = (
    "A recorded normal HTTP call containing the parameter (baseline_call_id), the parameter "
    "name and location, an oracle kind enabled for this run, and, when the call needed a "
    "session, the account alias listed in pinned_facts.accounts. The worker obtains the "
    "session with auth_context_handoff; do not write an auth context ID."
)

_RETRY_ID_SENTENCE = {
    CONTEXT_MODE_LEGACY: (
        "Use new intent IDs that do not appear in prior_decisions or executed_intent_ids."
    ),
    CONTEXT_MODE_INTENT_LINEAGE: (
        "Use new intent IDs that do not appear in prior_decisions or intent_ledger."
    ),
}


def _check_mode(context_mode: object) -> str:
    """The mode whose prompts and retry sentence apply. pi_compaction (Iter53) plans with the
    legacy decision schema and prompts, so it resolves to legacy here."""
    if type(context_mode) is not str or context_mode not in CONTEXT_MODES:
        raise ValueError("context_mode must be one of " + ", ".join(CONTEXT_MODES))
    if context_mode == CONTEXT_MODE_PI_COMPACTION:
        return CONTEXT_MODE_LEGACY
    return context_mode


def lineage_prompt_names(context_mode: str) -> dict[str, str]:
    """Legacy prompt name -> the name to load in `context_mode`.

    Legacy mode maps every name to itself, so a call site that always looks its prompt up here
    loads the byte-identical legacy file. Lineage mode maps the prompts that name removed keys,
    ask for an auth context ID, or (Iteration 16 P1) read `sqli_input_queue` to their lineage
    variants (section 6.6). The guidance of the lineage segment itself is
    `INTENT_LINEAGE_GUIDANCE_PROMPT`.
    """
    if _check_mode(context_mode) == CONTEXT_MODE_LEGACY:
        return {name: name for name in _LEGACY_PROMPTS}
    return dict(_LINEAGE_PROMPTS)


def lineage_profile_card_overrides() -> dict[str, dict[str, str]]:
    """Selection-card fields replaced in the lineage decision schema, by profile ID.

    The profile JSON stays untouched because its text is part of the legacy system prompt (I1);
    slice A applies this to the matching `x-available_profiles` entry in lineage mode only.
    """
    return {"pentest_oracle": {"prerequisites": _ORACLE_PREREQUISITES_LINEAGE}}


def apply_profile_card_overrides(profile_field: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of a `planner_profile_field` value with the lineage card overrides applied.

    Only fields of cards that are present change; every other key, including
    `x-capability-digest` and the card order, is kept. The input is not mutated.
    """
    out = copy.deepcopy(dict(profile_field))
    overrides = lineage_profile_card_overrides()
    cards = out.get("x-available_profiles")
    if isinstance(cards, list):
        for card in cards:
            if isinstance(card, dict) and card.get("id") in overrides:
                for key, value in overrides[card["id"]].items():
                    if key in card:
                        card[key] = value
    return out


def decision_retry_id_sentence(context_mode: str) -> str:
    """The last sentence of the planner's decision retry message (`planner/planning.py`)."""
    return _RETRY_ID_SENTENCE[_check_mode(context_mode)]


# --------------------------------------------------------------------------- constants

LINEAGE_SEGMENT_KEYS: tuple[str, ...] = (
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
_SPLICE_AT = "prior_summaries"
_REMOVED_LEGACY_KEYS = frozenset({"executed_intent_ids", "prior_summaries_guidance"})
# Iteration 2 (design section 5 row 2): static per-run domain guidance the legacy payload places
# after every volatile key. The splice moves the present ones, in this order, to just before the
# lineage segment so they join the byte-stable prefix that ends in the append-only intent_ledger.
_HOISTED_GUIDANCE_KEYS: tuple[str, ...] = (
    "bola_guidance",
    "xss_guidance",
    "sqli_guidance",
    "file_download_guidance",
    "oracle_guidance",
    "login_guidance",
)
# Iteration 2 (design section 5 rows 3-4): decide-payload folding of the long-run history.
_FINDINGS_FULL_ROUNDS = 2
_FINDING_FOLD_KEYS: tuple[str, ...] = (
    "vulnerability_id", "id", "check", "verdict", "title", "target", "reason_code",
    "assurance_tier", "status", "intent_id", "source_intent_id", "worker_run_id", "call_ids",
    "evidence_ids", "evidence_omitted_count",
)
_FINDINGS_FOLDED_KEY = "findings_folded"
_DECISIONS_FULL = 3
_DECISION_SUMMARY_CHARS = 300
_DECISION_FOLD_MARK = "...[folded]"
# A bracketed redaction marker (`[masked]`, `[redacted]`, ...) is at most this long, brackets
# included, and holds no whitespace; the decision cut never lands inside one.
_REDACTION_MARKER_MAX_CHARS = 32

_DROP_KEYS: tuple[str, ...] = ("o4", "o3", "o1_latest", "o1_older", "o2")
_RANK_DROP_KEY: Mapping[int, str] = {1: "o4", 2: "o3", 3: "o1_latest", 4: "o1_older", 5: "o2"}
_RETRYABLE_ENDS = frozenset({
    "max_steps", "max_tool_calls", "output_truncated", "timeout", "model_error",
})
_O3_WINDOW = 4
_O1_WINDOW = 3
_DETAIL_CUTS: tuple[int, ...] = (1200, 0)
_VERDICT_RANK: Mapping[str, int] = {"FAIL": 0, "REVIEW": 1, "PASS": 2}
_MATRIX_PLAIN_ROWS = MAX_TEST_MATRIX_ROWS - TEST_MATRIX_FOLD_ROWS
_MAX_BLOCKER_INTENT_IDS = 3
_POINTER_KINDS: tuple[str, ...] = tuple(kind.value for kind in ReferenceKind)


def _dumps(value: Any) -> str:
    """The planner serializer (`planner/iterative.py`, `context_compaction._json_text`)."""
    return json.dumps(value, ensure_ascii=False)


# --------------------------------------------------------------------------- cards (6.2)


def _outcome_row(fact: Any) -> list[str]:
    return [fact.check, fact.verdict, fact.reason_code, fact.assurance_tier, fact.producer_kind]


def _card(record: IntentContextRecord, assessed: bool) -> dict[str, Any]:
    card = record.card
    return {
        "id": card.intent_id,
        "attempt": card.attempt,
        "round": card.round_index,
        "profile": card.profile_id,
        "worker": card.worker_run_id,
        "label": card.label,
        "subject": card.subject,
        "end": card.end,
        "clean": card.clean,
        "vis": card.visibility.value,
        "skip": card.skip_kind.value,
        "outcomes": [_outcome_row(fact) for fact in card.outcomes] if assessed else [],
        "outcomes_omitted": card.outcomes_omitted if assessed else 0,
        "blockers": [[cls, code] for cls, code in card.blockers] if assessed else [],
        "blockers_omitted": card.blockers_omitted if assessed else 0,
        "txn": card.txn_count,
        "evidence": card.evidence_count,
        "discoveries": list(card.discovery_ids),
        "discovery_count": card.discovery_count,
        "parents": [[edge.kind.value, edge.target_id] for edge in card.parents],
        "parents_omitted": card.parents_omitted,
        "suppressed": card.suppressed,
    }


# --------------------------------------------------------------------------- overlay (6.3)


def _overlay_candidate(record: IntentContextRecord) -> bool:
    """Skipped, private and tombstone records are never candidates: their card is all."""
    return not record.redacted and record.visibility in (Visibility.SHAREABLE,
                                                          Visibility.NOT_CLEAN)


def _resolved_by_later_clean(
    records: Sequence[IntentContextRecord], record: IntentContextRecord,
) -> bool:
    """O3: a later record with the same non-empty subject and profile ran and ended clean.
    A later skipped or failed attempt does not resolve it."""
    subject = record.card.subject
    if not subject:
        return False
    key = (record.round_index, record.entry_seq)
    return any(
        (other.round_index, other.entry_seq) > key and _overlay_candidate(other)
        and other.card.clean and other.card.subject == subject
        and other.profile_id == record.profile_id
        for other in records
    )


def _referenced_record(records: Sequence[IntentContextRecord], intent_id: str) -> int | None:
    """The executed attempt of `intent_id`, else its latest attempt (the snapshot's rule)."""
    attempts = [index for index, record in enumerate(records) if record.intent_id == intent_id]
    for index in attempts:
        if records[index].card.skip_kind is SkipKind.NONE:
            return index
    return attempts[-1] if attempts else None


def _overlay_rules(
    records: Sequence[IntentContextRecord], planning_round: int, open_intent_ids: frozenset[str],
) -> dict[int, set[str]]:
    rules: dict[int, set[str]] = {}
    for index, record in enumerate(records):
        if not _overlay_candidate(record):
            continue
        held: set[str] = set()
        if record.intent_id in open_intent_ids:
            held.add("o4")
        if (
            (record.card.end in _RETRYABLE_ENDS or record.error_code == "tool_errors")
            and planning_round - record.round_index <= _O3_WINDOW
            and not _resolved_by_later_clean(records, record)
        ):
            held.add("o3")
        if record.round_index >= planning_round - _O1_WINDOW:
            held.add("o1")
        if held:
            rules[index] = held
    # O2: one hop from a candidate by O4, O3 or O1, over depends_on and prior_intent_refs.
    referenced: set[str] = set()
    for index in rules:
        for edge in records[index].edges:
            if edge.kind in (EdgeKind.DEPENDS_ON, EdgeKind.PRIOR_INTENT_REF):
                referenced.add(edge.target_id)
    for target in sorted(referenced):
        chosen = _referenced_record(records, target)
        if chosen is not None and _overlay_candidate(records[chosen]):
            rules.setdefault(chosen, set()).add("o2")
    return rules


def _rank(held: set[str], round_index: int, planning_round: int) -> int:
    if "o4" in held:
        return 1
    if "o3" in held:
        return 2
    if "o1" in held:
        return 3 if round_index == planning_round - 1 else 4
    return 5


def _overlay_record(
    record: IntentContextRecord, active_by: Sequence[str], assessed: bool,
) -> dict[str, Any]:
    omitted = {item.reference_kind.value: item.count for item in record.pointers_omitted}
    return {
        "id": record.intent_id,
        "attempt": record.attempt,
        "round": record.round_index,
        "profile": record.profile_id,
        "worker": record.worker_run_id,
        "active_by": list(active_by),
        "end": record.card.end,
        "clean": record.card.clean,
        "vis": record.visibility.value,
        "outcomes": [_outcome_row(fact) for fact in record.outcomes] if assessed else [],
        "outcomes_omitted": record.outcomes_omitted if assessed else 0,
        "outcomes_available": record.outcomes_available and assessed,
        "pointers": [
            [pointer.owner_worker_run_id, pointer.reference_kind.value, pointer.reference_id]
            for pointer in record.pointers
        ],
        "pointers_omitted": {kind: omitted.get(kind, 0) for kind in _POINTER_KINDS},
        "detail_text": record.detail_text,
        "detail_omitted_bytes": record.detail_omitted_bytes,
        "error_code": record.error_code,
    }


def _cut_detail(item: dict[str, Any], chars: int) -> bool:
    """Cut `detail_text` to `chars` characters, adding the cut UTF-8 bytes to the count."""
    text = item["detail_text"]
    if len(text) <= chars:
        return False
    kept = text[:chars]
    item["detail_omitted_bytes"] += len(text.encode("utf-8")) - len(kept.encode("utf-8"))
    item["detail_text"] = kept
    return True


def _overlay(
    records: Sequence[IntentContextRecord], planning_round: int, open_intent_ids: frozenset[str],
    assessed: bool,
) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    rules = _overlay_rules(records, planning_round, open_intent_ids)

    def rank(index: int) -> int:
        return _rank(rules[index], records[index].round_index, planning_round)

    # A total order: (round_index, entry_seq) is unique within a snapshot.
    order = sorted(
        rules, key=lambda i: (rank(i), -records[i].round_index, -records[i].entry_seq),
    )
    omitted = {key: 0 for key in (*_DROP_KEYS, "detail_trimmed")}
    kept = order[:MAX_OVERLAY_RECORDS]
    for index in order[MAX_OVERLAY_RECORDS:]:
        omitted[_RANK_DROP_KEY[rank(index)]] += 1
    items = {index: _overlay_record(records[index], sorted(rules[index]), assessed)
             for index in kept}

    def size() -> int:
        return len(_dumps([items[i] for i in sorted(items)]).encode("utf-8"))

    while items and size() > MAX_OVERLAY_BYTES:
        walk = [index for index in reversed(kept) if index in items]   # worst rank first
        for limit in _DETAIL_CUTS:
            for index in walk:
                if size() <= MAX_OVERLAY_BYTES:
                    break
                if _cut_detail(items[index], limit):
                    omitted["detail_trimmed"] += 1
        if size() <= MAX_OVERLAY_BYTES:
            break
        worst = walk[0]
        del items[worst]
        omitted[_RANK_DROP_KEY[rank(worst)]] += 1
    emitted = [items[index] for index in sorted(items)]                # ledger order
    return emitted, len(emitted) + sum(omitted[key] for key in _DROP_KEYS), omitted


# --------------------------------------------------------------------------- unresolved (6.4)


def _retry_requests(
    round_input: LineageRoundInput, retry_requests: RetryLedger | None,
) -> dict[str, Any]:
    """The three `retry_requests*` keys of `lineage_unresolved` (ENH-01), or {} for a run in
    which no worker has asked for a retry, so its payload keeps the earlier shape.

    Only active requests are listed: one that was retried, resolved or ran out of retry budget
    is gone from the list. What is shown is `retry_requests.retry_projection`, the same
    projection both `retry_of` gates admit against: a request is omitted (and counted) when its
    source intent is not a visible record of this snapshot or an identifier is excluded; a row
    holds host-validated identifiers, fixed tokens and integers only.
    """
    if retry_requests is None:
        return {}
    if not isinstance(retry_requests, RetryLedger):
        raise LineageContractError("retry_requests must be a RetryLedger")
    if not retry_requests.entries:
        return {}
    projection = retry_projection(retry_requests, round_input)
    return {
        "retry_requests": [dict(row) for row in projection.rows],
        "retry_requests_total": projection.total,
        "retry_requests_omitted": projection.total - len(projection.rows),
    }


def _final_review_sweep(final_review_sweep: Mapping[str, Any] | None) -> dict[str, Any]:
    """The `final_review_sweep` key of `lineage_unresolved` (ENH-02), or {} outside a sweep
    round. The object is rebuilt from its two integers (`retry_requests.sweep_marker`), so
    nothing but the fixed keys, one boolean and two bounded integers reaches the planner."""
    if final_review_sweep is None:
        return {}
    if (
        not isinstance(final_review_sweep, Mapping)
        or set(final_review_sweep) != {"active", "round", "rounds_left"}
        or final_review_sweep["active"] is not True
    ):
        raise LineageContractError("final_review_sweep must be a sweep marker")
    try:
        marker = sweep_marker(final_review_sweep["round"], final_review_sweep["rounds_left"])
    except ValueError as exc:
        raise LineageContractError(str(exc)) from exc
    return {"final_review_sweep": marker}


def _lineage_unresolved(
    round_input: LineageRoundInput, open_required_work: Mapping[str, Sequence[str]],
    retry_requests: RetryLedger | None = None,
    final_review_sweep: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    exclusion = round_input.exclusion
    pairs: list[list[Any]] = []
    total = omitted = 0
    for work_id, intent_ids in open_required_work.items():
        total += 1
        if (
            type(work_id) is not str or not INTENT_ID.match(work_id)
            or exclusion.excluded_identifier(work_id) or len(pairs) >= MAX_OPEN_REQUIRED_WORK
        ):
            omitted += 1
            continue
        pairs.append([work_id, len(intent_ids)])
    return {
        "incomplete_intent_count": sum(
            1 for record in round_input.snapshot.records
            if record.card.skip_kind is not SkipKind.NONE or record.error_code
        ),
        "open_required_work": pairs,
        "open_required_work_total": total,
        "open_required_work_omitted": omitted,
        **_retry_requests(round_input, retry_requests),
        **_final_review_sweep(final_review_sweep),
    }


# --------------------------------------------------------------------------- pinned facts (6.4)


def _accounts(round_input: LineageRoundInput) -> dict[str, Any]:
    accounts = round_input.accounts
    if accounts is None:
        return {"accounts_available": False, "accounts": [], "accounts_total": 0,
                "accounts_omitted_count": 0}
    excluded = round_input.exclusion.excluded
    rows = []
    for row in accounts.rows:
        # The input's constructor already refused excluded rows; this re-check keeps the rule
        # fail closed for a probe that grew stricter, and the identity kept + omitted = total.
        if len(rows) >= MAX_ACCOUNT_ROWS or excluded(row.origin) or excluded(row.account):
            continue
        rows.append({"origin": row.origin, "account": row.account, "state": row.state})
    return {
        "accounts_available": True,
        "accounts": rows,
        "accounts_total": accounts.total,
        "accounts_omitted_count": accounts.total - len(rows),
    }


def _matrix_rank(row: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        _VERDICT_RANK[row["verdict"]], -row["round"], row["subject"].encode("utf-8"),
        row["check"].encode("utf-8"), row["profile"].encode("utf-8"),
    )


def _group_rank(key: tuple[str, str]) -> tuple[int, bytes]:
    return (_VERDICT_RANK[key[0]], key[1].encode("utf-8"))


def _matrix_source(records: Sequence[IntentContextRecord]) -> list[dict[str, Any]]:
    """The latest outcome per (subject, check, profile) over non-tombstone records; `attempts`
    counts the records with an outcome for that key."""
    latest: dict[tuple[str, str, str], dict[str, Any]] = {}
    attempts: dict[tuple[str, str, str], set[tuple[int, int]]] = {}
    for record in records:
        if record.redacted:
            continue
        for fact in sorted(record.outcomes, key=lambda item: item.finding_index):
            key = (record.card.subject, fact.check, record.profile_id)
            attempts.setdefault(key, set()).add((record.round_index, record.entry_seq))
            latest[key] = {
                "subject": key[0], "check": key[1], "profile": key[2],
                "verdict": fact.verdict, "reason_code": fact.reason_code,
                "assurance_tier": fact.assurance_tier, "intent_id": record.intent_id,
                "round": record.round_index,
            }
    return sorted(
        ({**row, "attempts": len(attempts[key])} for key, row in latest.items()),
        key=_matrix_rank,
    )


def _project_matrix(
    source: Sequence[Mapping[str, Any]], plain_cap: int, fold_cap: int,
) -> tuple[list[dict[str, Any]], int]:
    """Section 6.4 projection with caps (P, F): plain rows by rank, then fold rows by group."""
    ranked = sorted(source, key=_matrix_rank)
    if len(ranked) <= plain_cap + fold_cap:
        return [dict(row) for row in ranked], 0
    plain = [dict(row) for row in ranked[:plain_cap]]
    groups: dict[tuple[str, str], int] = {}
    for row in ranked[plain_cap:]:
        key = (row["verdict"], row["profile"])
        groups[key] = groups.get(key, 0) + 1
    ordered = sorted(groups, key=_group_rank)
    folds = [
        {"fold": True, "verdict": verdict, "profile": profile, "count": groups[(verdict, profile)]}
        for verdict, profile in ordered[:fold_cap]
    ]
    return plain + folds, sum(groups[key] for key in ordered[fold_cap:])


def _blocker_registry(records: Sequence[IntentContextRecord]) -> list[dict[str, Any]]:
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
            "scope": scope,
            "class": cls,
            "code": code,
            "count": len(members),
            "first_round": min(record.round_index for record in members),
            "last_round": max(record.round_index for record in members),
            "intent_ids": [record.intent_id for record in newest[:_MAX_BLOCKER_INTENT_IDS]],
            "retry": BLOCKER_RETRY[cls],
        })
    rows.sort(key=lambda row: (
        -row["last_round"], BLOCKER_CLASSES.index(row["class"]), row["code"].encode("utf-8"),
        row["scope"].encode("utf-8"),
    ))
    return rows


def _pinned_facts(round_input: LineageRoundInput, *, decide: bool) -> dict[str, Any]:
    out: dict[str, Any] = _accounts(round_input) if decide else {}
    # The one bit that decides both availability flags, on decide and on finalize.
    assessed = round_input.assurance_policy_present
    if assessed:
        records = round_input.snapshot.records
        source = _matrix_source(records)
        matrix, matrix_omitted = _project_matrix(
            source, _MATRIX_PLAIN_ROWS, TEST_MATRIX_FOLD_ROWS,
        )
        blockers = _blocker_registry(records)
    else:
        source, matrix, matrix_omitted, blockers = [], [], 0, []
    out.update({
        "test_matrix_available": assessed,
        "test_matrix": matrix,
        "test_matrix_total": len(source),
        "test_matrix_omitted_count": matrix_omitted,
        "blockers_available": assessed,
        "blockers": blockers[:MAX_BLOCKER_ROWS],
        "blockers_total": len(blockers),
        "blockers_omitted_count": max(0, len(blockers) - MAX_BLOCKER_ROWS),
    })
    return out


# --------------------------------------------------------------------------- segment (6.1)


def _check_wire_ints(value: Any, path: str = "segment") -> None:
    """Every lineage-owned integer is an int in 0..MAX_WIRE_INT (section 6.2); fail closed."""
    if type(value) is bool or isinstance(value, str) or value is None:
        return
    if isinstance(value, int):
        if not 0 <= value <= MAX_WIRE_INT:
            raise LineageContractError(f"{path} is outside 0..{MAX_WIRE_INT}")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            _check_wire_ints(item, f"{path}.{key}")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_wire_ints(item, f"{path}[{index}]")
        return
    raise LineageContractError(f"{path} has a non-JSON value")


def _open_work(open_required_work: Mapping[str, Sequence[str]]) -> dict[str, tuple[str, ...]]:
    if not isinstance(open_required_work, Mapping):
        raise LineageContractError("open_required_work must be a mapping")
    out: dict[str, tuple[str, ...]] = {}
    for work_id, intent_ids in open_required_work.items():
        if isinstance(intent_ids, str) or not isinstance(intent_ids, Sequence):
            raise LineageContractError("open_required_work values are sequences of intent IDs")
        out[work_id] = tuple(intent_ids)
    return out


def _segment(
    round_input: LineageRoundInput, open_required_work: Mapping[str, Sequence[str]], *,
    decide: bool, guidance: str, retry_requests: RetryLedger | None = None,
    final_review_sweep: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    work = _open_work(open_required_work)
    records = round_input.snapshot.records
    assessed = round_input.assurance_policy_present
    # O4 reads the open-work input only, never a card's clean flag. The IDs are matched against
    # records, not emitted, so an excluded work entry still marks its own listed intents.
    open_ids = frozenset(
        intent_id for intent_ids in work.values() for intent_id in intent_ids
        if type(intent_id) is str
    )
    overlay, overlay_total, overlay_omitted = _overlay(
        records, round_input.round_index, open_ids, assessed,
    )
    segment = {
        "intent_lineage_guidance": guidance,
        "intent_ledger_schema": SCHEMA_VERSION,
        "intent_ledger": [_card(record, assessed) for record in records],
        "intent_ledger_total": len(records),
        "lineage_unresolved": _lineage_unresolved(
            round_input, work, retry_requests, final_review_sweep,
        ),
        "pinned_facts": _pinned_facts(round_input, decide=decide),
        "active_intent_contexts": overlay,
        "active_intent_contexts_total": overlay_total,
        "active_intent_contexts_omitted": overlay_omitted,
    }
    _check_wire_ints({key: value for key, value in segment.items()
                      if key != "intent_lineage_guidance"})
    return segment


def decide_segment(
    round_input: LineageRoundInput, open_required_work: Mapping[str, Sequence[str]], *,
    guidance: str, retry_requests: RetryLedger | None = None,
    final_review_sweep: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The nine-key decide segment of an already verified round input."""
    return _segment(
        round_input, open_required_work, decide=True, guidance=guidance,
        retry_requests=retry_requests, final_review_sweep=final_review_sweep,
    )


def finalize_segment(
    round_input: LineageRoundInput, open_required_work: Mapping[str, Sequence[str]], *,
    guidance: str, retry_requests: RetryLedger | None = None,
) -> dict[str, Any]:
    """The finalize segment: the decide segment without the four `accounts*` keys."""
    return _segment(
        round_input, open_required_work, decide=False, guidance=guidance,
        retry_requests=retry_requests,
    )


def splice_lineage_segment(
    legacy_payload: Mapping[str, Any], segment: Mapping[str, Any],
) -> dict[str, Any]:
    """Section 6.1: `prior_summaries` is replaced at its position by the segment;
    `executed_intent_ids` and `prior_summaries_guidance` are removed; every other key keeps its
    value (copied) and its position. The legacy payload is not mutated.

    Iteration 2 amendment: the present `_HOISTED_GUIDANCE_KEYS` move, in that order, from their
    legacy tail position to immediately before `intent_lineage_guidance`."""
    if _SPLICE_AT not in legacy_payload:
        raise LineageContractError("the legacy payload has no prior_summaries key to replace")
    clash = sorted(set(LINEAGE_SEGMENT_KEYS) & set(legacy_payload))
    if clash:
        raise LineageContractError("the legacy payload already holds lineage keys")
    if tuple(segment) != LINEAGE_SEGMENT_KEYS:
        raise LineageContractError("the lineage segment keys are not the nine of section 6.1")
    out: dict[str, Any] = {}
    for key, value in legacy_payload.items():
        if key == _SPLICE_AT:
            # Iteration 2: the static guidance keys join the run-invariant prefix (I9).
            for hoisted in _HOISTED_GUIDANCE_KEYS:
                if hoisted in legacy_payload:
                    out[hoisted] = copy.deepcopy(legacy_payload[hoisted])
            out.update(copy.deepcopy(dict(segment)))
        elif key not in _REMOVED_LEGACY_KEYS and key not in _HOISTED_GUIDANCE_KEYS:
            out[key] = copy.deepcopy(value)
    return out


def _scrub_prior_decisions(
    payload: dict[str, Any], round_input: LineageRoundInput,
) -> dict[str, Any]:
    """Drop from the copied legacy `prior_decisions[].intent_ids` every ID the current exclusion
    state excludes or whose record is a tombstone, so an ID fingerprinted after it was accepted
    leaves the planner input with its ledger card (review: independent egress defect).

    `payload` is the splice output, which owns its copies; an untouched payload is returned
    unchanged, so the wire bytes of a run without exclusions do not move."""
    decisions = payload.get("prior_decisions")
    if not isinstance(decisions, list):
        return payload
    exclusion = round_input.exclusion
    tombstoned = frozenset(
        record.intent_id for record in round_input.snapshot.records if record.redacted
    )
    for decision in decisions:
        if not isinstance(decision, dict) or not isinstance(decision.get("intent_ids"), list):
            continue
        decision["intent_ids"] = [
            item for item in decision["intent_ids"]
            if type(item) is str and item not in tombstoned
            and not exclusion.excluded_identifier(item)
        ]
    return payload


def _finding_owners(
    legacy_payload: Mapping[str, Any],
) -> tuple[dict[int, Mapping[str, Any]], frozenset[int]]:
    """Top-level `findings` index -> the `prior_summaries` entry that reported it, and the
    indices whose attribution is ambiguous.

    `Finding` rows carry no intent ID, so the owner is the summary whose embedded `findings`
    hold an identical row. The run state appends every occurrence (`engine/run_state.py`), so
    only when the summaries report a serialized row exactly as often as it occurs at the top
    level does the k-th report (in summary order, i.e. execution order) claim the k-th
    occurrence. When the counts differ, which summary produced which occurrence is unknowable:
    a supplied summary may mention a row its worker never emitted (overclaim, Astra Iter2 P1),
    and a summary may omit a row its worker did emit (underclaim, Astra Iter3 P1), so pairing
    positionally could stamp another worker's identity on an occurrence. Every occurrence of
    that row is then ambiguous and must never be folded or stamped. A row no summary claims has
    no owner."""
    # Lineage-only twin of `context_compaction._dedupe_summary_findings` (legacy-only, byte-frozen
    # by I1): that pass requires unique prose-free keys; this one counts whole rows.
    findings = legacy_payload.get("findings")
    summaries = legacy_payload.get(_SPLICE_AT)
    if not isinstance(findings, list) or not isinstance(summaries, list):
        return {}, frozenset()
    occurrences: dict[str, list[int]] = {}
    for index, finding in enumerate(findings):
        if isinstance(finding, dict):
            occurrences.setdefault(_dumps(finding), []).append(index)
    reports: dict[str, list[Mapping[str, Any]]] = {}
    for entry in summaries:
        if not isinstance(entry, dict) or not isinstance(entry.get("findings"), list):
            continue
        for embedded in entry["findings"]:
            if isinstance(embedded, dict):
                key = _dumps(embedded)
                if key in occurrences:
                    reports.setdefault(key, []).append(entry)
    owners: dict[int, Mapping[str, Any]] = {}
    ambiguous: set[int] = set()
    for key, reporters in reports.items():
        slots = occurrences[key]
        if len(reporters) != len(slots):
            ambiguous.update(slots)
            continue
        for slot, entry in zip(slots, reporters, strict=True):
            owners[slot] = entry
    return owners, frozenset(ambiguous)


_OWNER_ID_KEYS = ("intent_id", "worker_run_id")


@dataclass(frozen=True, slots=True)
class _FindingAttribution:
    """The one resolved attribution of a top-level `findings` row (Iterations 2 and 3).

    Folding eligibility reads `round_index`; owner stamping reads `intent_id`,
    `worker_run_id` and `stampable`. Both come from `_resolve_finding_attribution`, so the
    IDs a folded row is stamped with are exactly the IDs that located its round.

    `intent_id` / `worker_run_id`: the agreed value of the row and its owning summary (the
    row's, else the owner's); `worker_run_id` is None when neither names a worker.
    `stampable`: the subset of `_OWNER_ID_KEYS` the owner supplies as a non-empty string and
    the row lacks (a row that names `source_intent_id` already names its intent)."""

    round_index: int
    intent_id: str
    worker_run_id: str | None
    stampable: tuple[str, ...]


def _resolve_finding_attribution(
    finding: Mapping[str, Any], owner: Mapping[str, Any] | None,
    records: Sequence[IntentContextRecord],
) -> _FindingAttribution | None:
    """The attribution of `finding`, or None when it is unknown or contradicted.

    The intent comes from the row itself (`intent_id` / `source_intent_id`) or else from its
    owning summary; the round always comes from `snapshot.records`, preferring the attempt of the
    worker named by the row (or else by its owner) and otherwise the latest attempt of the
    intent. A named worker that no record of the intent carries is a contradiction, not a
    preference: the attribution is then unknown (None) rather than taken from another attempt.

    The row and its owner are one attribution, never mixed: when both name an intent, or both
    name a worker, and the two disagree, the row's source is contradicted (None), so the row
    stays full instead of borrowing the owner's intent while ignoring the owner's conflicting
    worker (Astra Iter2 R2 P1). Likewise the row's own intent aliases must agree: a row naming
    both `intent_id` and `source_intent_id` with different values contradicts itself (None)
    (Astra Iter3 P2). Ambiguous occurrences (`_finding_owners`) never reach this resolver.

    Consequently every string-typed intent ID among the row's aliases and the owner's
    `intent_id` equals `intent_id`, and every string-typed worker ID equals
    `worker_run_id`; `_owner_stamp` relies on that to check egress on the resolved IDs."""
    aliases = {finding[key] for key in ("intent_id", "source_intent_id")
               if type(finding.get(key)) is str}
    if len(aliases) > 1:
        return None
    row_intent = next(iter(aliases), None)
    row_worker = finding.get("worker_run_id")
    row_worker = row_worker if type(row_worker) is str else None
    owner_intent = owner_worker = None
    if owner is not None:
        if type(owner.get("intent_id")) is str:
            owner_intent = owner["intent_id"]
        if type(owner.get("worker_run_id")) is str:
            owner_worker = owner["worker_run_id"]
    if row_intent is not None and owner_intent is not None and row_intent != owner_intent:
        return None
    if row_worker is not None and owner_worker is not None and row_worker != owner_worker:
        return None
    intent_id = row_intent if row_intent is not None else owner_intent
    if intent_id is None:
        return None
    worker = row_worker if row_worker is not None else owner_worker
    matches = [record for record in records if record.intent_id == intent_id
               and (worker is None or record.worker_run_id == worker)]
    if not matches:
        return None
    stampable = tuple(
        key for key, value in (("intent_id", owner_intent), ("worker_run_id", owner_worker))
        if value and key not in finding
        and not (key == "intent_id" and "source_intent_id" in finding)
    )
    return _FindingAttribution(
        round_index=max(record.round_index for record in matches), intent_id=intent_id,
        worker_run_id=worker, stampable=stampable,
    )


def _owner_stamp(
    attribution: _FindingAttribution, exclusion: ExclusionState,
    tombstoned_intents: frozenset[str],
) -> dict[str, str]:
    """Iteration 3 (design S3 3b): the owner IDs a folded row gains, or nothing.

    Called only for a row that folds. The `stampable` owner IDs of its attribution are stamped
    with their resolved values. Egress rule, as `_scrub_prior_decisions`: when any non-empty
    ID of the attribution belongs to a tombstone record or is refused by
    `exclusion.excluded_identifier`, nothing is stamped (all or nothing). The resolved IDs are
    the only IDs the row and its owner carry (`_resolve_finding_attribution`), so this covers
    every ID that would be stamped and every ID already on the row. A tombstone keeps its
    `intent_id` but blanks its `worker_run_id`, so a worker named by the attribution never
    matches one (the resolver then keeps the row full); the intent check covers the owner that
    names no worker."""
    if not attribution.stampable:
        return {}
    ids = {value for value in (attribution.intent_id, attribution.worker_run_id) if value}
    if ids & tombstoned_intents or any(
        exclusion.excluded_identifier(value) for value in sorted(ids)
    ):
        return {}
    resolved = {"intent_id": attribution.intent_id, "worker_run_id": attribution.worker_run_id}
    return {key: resolved[key] for key in attribution.stampable}


def _fold_finding(
    finding: Mapping[str, Any], stamp: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """The row reduced to `_FINDING_FOLD_KEYS`, in that order: its own value of each key, else
    `call_ids` from its evidence, else the owner ID from `stamp` (`_owner_stamp`).
    Preserve reference order and multiplicity for both ordinary folds and minimal retries.
    The downstream compactor applies the evidence limit and counts omissions once."""
    stamp = stamp or {}
    call_ids: list[str] = []
    evidence = finding.get("evidence")
    if "call_ids" not in finding and isinstance(evidence, list):
        call_ids = [
            ref["call_id"] for ref in evidence
            if isinstance(ref, Mapping) and type(ref.get("call_id")) is str and ref["call_id"]
        ]
    folded: dict[str, Any] = {}
    for key in _FINDING_FOLD_KEYS:
        if key in finding:
            folded[key] = copy.deepcopy(finding[key])
        elif key == "call_ids" and call_ids:
            folded[key] = call_ids
        elif key in stamp:
            folded[key] = stamp[key]
    return folded


def _fold_findings(
    payload: dict[str, Any], legacy_payload: Mapping[str, Any], round_input: LineageRoundInput,
) -> dict[str, Any]:
    """Iteration 2 (design section 5 row 3), decide payload only.

    Kept full: every FAIL row, every row whose producing record is from the last two rounds
    (`round >= planning_round - 2`), every row whose attribution is ambiguous (reporting
    summaries and occurrences differ in count), every row whose intent aliases disagree and
    every row whose record cannot be found. Older PASS and
    REVIEW rows keep only `_FINDING_FOLD_KEYS` plus `call_ids` from their evidence, and
    `findings_folded` (placed right after `findings`) counts them; nothing is emitted when no
    row folds, so early-round payloads keep their bytes.

    Iteration 3: a folded row also gains its owning summary's `intent_id` / `worker_run_id`
    when `_owner_stamp` allows it; full rows are never stamped. Both decisions read the one
    `_resolve_finding_attribution` result."""
    findings = payload.get("findings")
    planning_round = round_input.round_index
    if not isinstance(findings, list) or planning_round <= 1 or _FINDINGS_FOLDED_KEY in payload:
        return payload
    owners, ambiguous = _finding_owners(legacy_payload)
    records = round_input.snapshot.records
    tombstoned_intents = frozenset(record.intent_id for record in records if record.redacted)
    threshold = planning_round - _FINDINGS_FULL_ROUNDS
    folded_count = 0
    out_rows: list[Any] = []
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict) or finding.get("verdict") == "FAIL" or index in ambiguous:
            out_rows.append(finding)
            continue
        attribution = _resolve_finding_attribution(finding, owners.get(index), records)
        if attribution is None or attribution.round_index >= threshold:
            out_rows.append(finding)
            continue
        stamp = _owner_stamp(attribution, round_input.exclusion, tombstoned_intents)
        out_rows.append(_fold_finding(finding, stamp))
        folded_count += 1
    if not folded_count:
        return payload
    out: dict[str, Any] = {}
    for key, value in payload.items():
        out[key] = out_rows if key == "findings" else value
        if key == "findings":
            out[_FINDINGS_FOLDED_KEY] = folded_count
    return out


def _marker_safe_cut(text: str, limit: int) -> int:
    """`limit`, or the start of a bracketed redaction marker that straddles it.

    A marker straddles the cut when a `[` opens before `limit` with no `]` before `limit`, its
    `]` comes at or after `limit`, the whole marker is at most `_REDACTION_MARKER_MAX_CHARS`
    long and holds no whitespace or nested `[`. Cutting there would leave a broken `[ma`
    fragment in place of a recognizable `[masked]`, so the cut backs up to before the `[`."""
    start = text.rfind("[", max(0, limit - _REDACTION_MARKER_MAX_CHARS + 1), limit)
    if start < 0 or "]" in text[start:limit]:
        return limit
    end = text.find("]", limit, start + _REDACTION_MARKER_MAX_CHARS)
    if end < 0:
        return limit
    body = text[start + 1:end]
    if "[" in body or any(char.isspace() for char in body):
        return limit
    return start


def _fold_prior_decisions(payload: dict[str, Any]) -> dict[str, Any]:
    """Iteration 2 (design section 5 row 4), decide payload only: the last three decisions keep
    their full `summary`; an older summary longer than 300 characters keeps its first 300 and
    the `...[folded]` mark (fewer when the 300th character falls inside a redaction marker,
    which is then dropped whole rather than split). Every other field, scrubbed `intent_ids`
    included, is untouched."""
    decisions = payload.get("prior_decisions")
    if not isinstance(decisions, list):
        return payload
    for decision in decisions[:-_DECISIONS_FULL] if len(decisions) > _DECISIONS_FULL else ():
        if not isinstance(decision, dict):
            continue
        summary = decision.get("summary")
        if isinstance(summary, str) and len(summary) > _DECISION_SUMMARY_CHARS:
            cut = _marker_safe_cut(summary, _DECISION_SUMMARY_CHARS)
            decision["summary"] = summary[:cut] + _DECISION_FOLD_MARK
    return payload


REQUIREMENTS_KEY = "requirements"
REQUIREMENT_PROGRESS_KEY = "requirement_progress"


def _visible_progress(
    progress: Mapping[str, Mapping[str, Any]], round_input: LineageRoundInput,
) -> dict[str, dict[str, Any]]:
    """`requirement_progress` without a closure report ID the current exclusion state excludes
    or whose record is a tombstone (the `_scrub_prior_decisions` rule), and without any closure
    field but `reports` (a closure reason is unscreened planner text)."""
    exclusion = round_input.exclusion
    tombstoned = frozenset(
        record.intent_id for record in round_input.snapshot.records if record.redacted
    )
    out: dict[str, dict[str, Any]] = {}
    for rid, row in progress.items():
        closure = row.get("closure")
        out[rid] = {
            "status": row.get("status"),
            "closure": None if not isinstance(closure, Mapping) else {
                "reports": [
                    item for item in closure.get("reports", ())
                    if type(item) is str and item not in tombstoned
                    and not exclusion.excluded_identifier(item)
                ],
            },
        }
    return out


def _with_requirements(
    payload: dict[str, Any], tracker: RequirementTracker | None,
    round_input: LineageRoundInput,
) -> dict[str, Any]:
    """Iter49: place an active tracker's views; return `payload` itself otherwise.

    The static `requirements` catalog goes immediately before the first hoisted guidance key
    (or `intent_lineage_guidance`), inside the run-invariant prefix; the per-round
    `requirement_progress` goes last, after every volatile key, so it never breaks the shared
    prefix. A payload that already holds either key is refused."""
    if tracker is None or not tracker.active:
        return payload
    if REQUIREMENTS_KEY in payload or REQUIREMENT_PROGRESS_KEY in payload:
        raise LineageContractError("the legacy payload already holds requirement keys")
    anchor = next(
        key for key in (*_HOISTED_GUIDANCE_KEYS, LINEAGE_SEGMENT_KEYS[0]) if key in payload
    )
    out: dict[str, Any] = {}
    for key, value in payload.items():
        if key == anchor:
            out[REQUIREMENTS_KEY] = tracker.static_payload_view()
        out[key] = value
    out[REQUIREMENT_PROGRESS_KEY] = _visible_progress(
        tracker.progress_payload_view(), round_input,
    )
    return out


class LineagePayloadBuilder:
    """The production `PayloadBuilder` (`protocols.PayloadBuilder`, slice B).

    `guidance_text` is the value of `intent_lineage_guidance`; by default the static file
    `prompts/planner/intent_lineage_guidance.md`, read once on first use. The wire fixtures
    stand the literal `@intent_lineage_guidance` for that text.
    """

    def __init__(self, guidance_text: str | None = None) -> None:
        if guidance_text is not None and (type(guidance_text) is not str or not guidance_text):
            raise ValueError("guidance_text must be a non-empty string")
        self._guidance = guidance_text

    @property
    def guidance_text(self) -> str:
        if self._guidance is None:
            from base_harness.prompts import load_prompt

            self._guidance = load_prompt(INTENT_LINEAGE_GUIDANCE_PROMPT)
        return self._guidance

    def _build(
        self, legacy_payload: Mapping[str, Any], round_input: LineageRoundInput,
        handoff: LineageHandoff, *, decide: bool, expected_run_id: str, round_index: int,
        expected_policy_id: str, open_required_work: Mapping[str, Sequence[str]],
        retry_requests: RetryLedger | None = None,
        final_review_sweep: Mapping[str, Any] | None = None,
        requirement_tracker: RequirementTracker | None = None,
    ) -> dict[str, Any]:
        verified = require_round_input(
            round_input, handoff, expected_run_id=expected_run_id, round_index=round_index,
            expected_policy_id=expected_policy_id,
        )
        segment = _segment(verified, open_required_work, decide=decide,
                           guidance=self.guidance_text, retry_requests=retry_requests,
                           final_review_sweep=final_review_sweep)
        payload = _scrub_prior_decisions(splice_lineage_segment(legacy_payload, segment), verified)
        if not decide:
            # The one-shot finalize synthesis gains nothing from a stable prefix and reads the
            # full findings; only the guidance hoist of the splice applies to it.
            return _with_requirements(payload, requirement_tracker, verified)
        payload = _fold_prior_decisions(payload)
        return _with_requirements(
            _fold_findings(payload, legacy_payload, verified), requirement_tracker, verified,
        )

    def decide_payload(
        self, legacy_payload: Mapping[str, Any], round_input: LineageRoundInput,
        handoff: LineageHandoff, *, expected_run_id: str, round_index: int,
        expected_policy_id: str, open_required_work: Mapping[str, Sequence[str]],
        retry_requests: RetryLedger | None = None,
        final_review_sweep: Mapping[str, Any] | None = None,
        requirement_tracker: RequirementTracker | None = None,
    ) -> dict[str, Any]:
        return self._build(
            legacy_payload, round_input, handoff, decide=True, expected_run_id=expected_run_id,
            round_index=round_index, expected_policy_id=expected_policy_id,
            open_required_work=open_required_work, retry_requests=retry_requests,
            final_review_sweep=final_review_sweep, requirement_tracker=requirement_tracker,
        )

    def finalize_payload(
        self, legacy_payload: Mapping[str, Any], round_input: LineageRoundInput,
        handoff: LineageHandoff, *, expected_run_id: str, round_index: int,
        expected_policy_id: str, open_required_work: Mapping[str, Sequence[str]],
        retry_requests: RetryLedger | None = None,
        requirement_tracker: RequirementTracker | None = None,
    ) -> dict[str, Any]:
        return self._build(
            legacy_payload, round_input, handoff, decide=False, expected_run_id=expected_run_id,
            round_index=round_index, expected_policy_id=expected_policy_id,
            open_required_work=open_required_work, retry_requests=retry_requests,
            requirement_tracker=requirement_tracker,
        )
