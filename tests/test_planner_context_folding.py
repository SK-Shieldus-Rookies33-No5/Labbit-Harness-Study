"""Iteration 29: sliding-window folding of the planner's intent ledger and the one
minimal-context retry after a planner model refusal.

Contract owners: `planner/ledger_folding.py` (`fold_planner_ledger`), the fold call in
`planner/iterative.py` (`build_decision_messages`, `is_model_refusal`) and the retry in
`Planner._decide` (`planner/planning.py`). What a failure means for a user: a long
intent-lineage run either sends the planner model an ever-growing ledger again, loses track of
finished or still-open work in the planner view, or stops for good on a provider refusal that a
smaller view of the same state would have passed.

Expected values come from the inputs written in each test (which records are old, settled,
unresolved or pinned) and from the Iteration 29 brief (window of 5 rounds, one retry), never from
the folding code. The stored lineage records are checked through the unchanged
`check_prior_intent_refs` / `disclose_prior_intent`; the archived event through a real
`run.sqlite3` opened with `RunDB`.

Scripted models only: nothing here shows that a real provider accepts the minimal payload
(AGENTS.md). The refusals are scripted `finish_reason=refusal` responses, a Responses-API
`refusal` content part, and `ModelError`s shaped like a provider content-filter error.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import httpx
import lineage_fakes as fx
import pytest
from test_intent_lineage_integration import (
    COMPLETE,
    HOST,
    LEGACY,
    LINEAGE,
    TARGET,
    RoundPlanner,
    ScriptWorker,
    _continue,
    _http,
    _intent,
    _message,
    _recording_model,
    _registry,
    _user_payload,
)
from test_intent_lineage_iter2_payload import build, dumps, legacy_payload

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig, ToolLimits
from base_harness.context_compaction import compact_planner_payload
from base_harness.deadline import DeadlineExceeded
from base_harness.engine import ExplorationEngine
from base_harness.errors import (
    ModelContextLimitError,
    ModelError,
    PlannerError,
    PlannerRefusalError,
)
from base_harness.intent_context import (
    POLICY_1_ID,
    SkipKind,
    check_prior_intent_refs,
    disclose_prior_intent,
)
from base_harness.planner import Planner, ledger_folding, lineage_payload
from base_harness.planner.iterative import is_model_refusal
from base_harness.planner.ledger_folding import (
    FOLDED_SUMMARY_KEY,
    LEDGER_FULL_ROUNDS,
    MAX_FOLDED_ROWS,
    fold_planner_ledger,
)
from base_harness.run_db import RunDB
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    AssurancePolicy,
    EngineStopReason,
    EventType,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    ScopeSpec,
    StopReason,
    Verdict,
)
from base_harness.worker_profiles import load_snapshot

RUN = fx.RUN_ID
GUARD = EventType.GUARD.value
RETRY_KIND = "planner_minimal_context_retry"
FOLD_ROW_KEYS = ["id", "round", "profile", "subject", "end", "folded", "pass", "fail"]
LONG = "observed detail " * 60

# ---------------------------------------------------------------- the long run of the unit tests
# Five records per round. Entry 0 has no outcome, entry 1 one PASS, entry 2 one FAIL; entries 3
# and 4 are settled like entry 0 except for the special cases below (all in rounds the window of
# a round-25 plan no longer covers).
REVIEW_OPEN = "s2_3"        # REVIEW outcome, nothing later on its subject: unresolved
REVIEW_RESOLVED = "s3_3"    # REVIEW outcome on /api/retry, settled again by s7_3: folds
RESOLVER = "s7_3"
BLOCKED = "s4_4"            # a blocked tool call: blocker
NOT_CLEAN = "s5_4"          # stopped at max_steps: not clean
SKIPPED = "s6_4"            # never admitted: skipped
OPEN_WORK = "s1_0"          # listed by an open required_work entry (pinned by the caller)
UNRESOLVED = {REVIEW_OPEN, BLOCKED, NOT_CLEAN, SKIPPED}


def _record(round_index: int, seq: int):
    identifier = f"s{round_index}_{seq}"
    kwargs: dict[str, Any] = {"detail": LONG}
    if seq == 1:
        kwargs.update(profile="sqli_exposure", outcomes=[("sqli", Verdict.PASS, "R_PASS")])
    if seq == 2:
        kwargs.update(profile="xss_proof", outcomes=[("xss", Verdict.FAIL, "R_FAIL")])
    if identifier == REVIEW_OPEN:
        kwargs.update(outcomes=[("idor", Verdict.REVIEW, "R_REVIEW")])
    if identifier == REVIEW_RESOLVED:
        kwargs.update(outcomes=[("idor", Verdict.REVIEW, "R_REVIEW")], subject_path="/api/retry")
    if identifier == RESOLVER:
        kwargs.update(outcomes=[("idor", Verdict.PASS, "R_PASS")], subject_path="/api/retry")
    if identifier == BLOCKED:
        kwargs.update(blocked_tools=("http_send",))
    if identifier == NOT_CLEAN:
        kwargs.update(stop=StopReason.MAX_STEPS)
    if identifier == SKIPPED:
        kwargs.update(skip=SkipKind.NOT_ADMITTED)
    return fx.synthetic_record(round_index, seq, **kwargs)


def long_run(rounds: int) -> tuple:
    return tuple(_record(r, seq) for r in range(1, rounds + 1) for seq in range(5))


def unfolded(records, planning: int) -> dict[str, Any]:
    """The decide payload of the production builder, before the planner-view fold."""
    return build(records, planning, legacy_payload(planning))


def folded(records, planning: int, **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("pinned_intent_ids", {OPEN_WORK})
    return dict(fold_planner_ledger(unfolded(records, planning), planning_round=planning,
                                    **kwargs))


def _rows(payload: dict[str, Any], *, is_folded: bool) -> list[dict[str, Any]]:
    return [row for row in payload["intent_ledger"]
            if not row.get("rollup") and bool(row.get("folded")) is is_folded]


# =========================================================================== short runs


@pytest.mark.parametrize("planning", range(1, LEDGER_FULL_ROUNDS + 2))
def test_run_inside_the_window_is_returned_unchanged(planning):
    """Rounds 1..5 executed (planning round <= 6): the same object, so the same bytes."""
    payload = unfolded(long_run(planning - 1), planning)
    before = dumps(payload)
    out = fold_planner_ledger(payload, planning_round=planning)
    assert out is payload
    assert dumps(out) == before and FOLDED_SUMMARY_KEY not in out


def test_first_round_past_the_window_folds_only_round_one():
    payload = folded(long_run(6), 7, pinned_intent_ids=())
    assert sorted(row["id"] for row in _rows(payload, is_folded=True)) == [
        f"s1_{seq}" for seq in range(5)]
    assert payload[FOLDED_SUMMARY_KEY]["rounds"] == [1, 1]


def test_payload_without_a_ledger_is_returned_unchanged():
    legacy = legacy_payload(30)
    assert fold_planner_ledger(legacy, planning_round=30) is legacy
    assert fold_planner_ledger(legacy, planning_round=30, minimal=True) is legacy


# =========================================================================== long run


def test_long_run_folds_old_settled_cards_and_keeps_recent_and_unresolved_detail():
    records = long_run(24)                                  # 120 cards, planning round 25
    assert len(records) == 120
    before = unfolded(records, 25)
    payload = folded(records, 25)
    full = _rows(payload, is_folded=False)
    compact = _rows(payload, is_folded=True)
    recent = {r.intent_id for r in records if r.round_index >= 25 - LEDGER_FULL_ROUNDS}
    assert len(recent) == 25
    expected_full = recent | UNRESOLVED | {OPEN_WORK}
    assert {card["id"] for card in full} == expected_full
    assert {row["id"] for row in compact} == {r.intent_id for r in records} - expected_full
    # A card that stays full keeps the exact card the builder wrote.
    by_id = {card["id"]: card for card in before["intent_ledger"]}
    assert all(card == by_id[card["id"]] for card in full)
    # The ledger keeps its order, its total and one row per record.
    assert [row["id"] for row in payload["intent_ledger"]] == [r.intent_id for r in records]
    assert payload["intent_ledger_total"] == before["intent_ledger_total"] == 120
    # Unresolved detail is still there to act on.
    assert by_id[REVIEW_OPEN]["outcomes"][0][1] == "REVIEW"
    assert by_id[BLOCKED]["blockers"] and by_id[NOT_CLEAN]["clean"] is False
    assert by_id[SKIPPED]["skip"] != ""


def test_compact_row_keeps_identifiers_and_counts_and_drops_the_prose():
    records = long_run(24)
    before = {card["id"]: card for card in unfolded(records, 25)["intent_ledger"]}
    rows = {row["id"]: row for row in _rows(folded(records, 25), is_folded=True)}
    passed, failed, plain = rows["s8_1"], rows["s8_2"], rows["s8_0"]
    for row in (passed, failed, plain):
        assert list(row) == FOLD_ROW_KEYS and row["folded"] is True
        card = before[row["id"]]
        assert (row["round"], row["profile"], row["subject"], row["end"]) == (
            8, card["profile"], card["subject"], "completed")
    assert (passed["profile"], passed["pass"], passed["fail"]) == ("sqli_exposure", 1, 0)
    assert (failed["profile"], failed["pass"], failed["fail"]) == ("xss_proof", 0, 1)
    assert (plain["pass"], plain["fail"]) == (0, 0)
    text = dumps(list(rows.values()))
    assert "work s8_1" not in text and "R_PASS" not in text and "w-8-1" not in text
    # A REVIEW card superseded by a later settled card of its subject folds with its count.
    resolved = rows[REVIEW_RESOLVED]
    assert list(resolved) == [*FOLD_ROW_KEYS, "review"] and resolved["review"] == 1
    assert resolved["subject"] == before[RESOLVER]["subject"]


def test_summary_counts_the_folded_rows():
    payload = folded(long_run(24), 25)
    summary = payload[FOLDED_SUMMARY_KEY]
    compact = _rows(payload, is_folded=True)
    # 19 old rounds x 5 = 95 cards, minus 4 unresolved and the pinned one.
    assert summary["count"] == len(compact) == 95 - 5
    # One PASS and one FAIL per old round, plus the resolver's PASS (round 7).
    assert (summary["pass"], summary["fail"], summary["review"]) == (19 + 1, 19, 1)
    assert summary["rounds"] == [1, 19]
    assert (summary["full_rounds"], summary["minimal"]) == (LEDGER_FULL_ROUNDS, False)
    assert list(payload).index(FOLDED_SUMMARY_KEY) == list(payload).index(
        "intent_ledger_total") + 1


def test_cards_the_payload_still_works_with_stay_full():
    """Active queues and registries pin their intents; settled queue rows do not."""
    records = long_run(24)
    payload = unfolded(records, 25)
    payload.update({
        "incomplete_work": [{"intent_id": "s2_0", "reason": "worker_incomplete"}],
        "input_candidates": [
            {"candidate_id": "cand-open", "source_intent_id": "s3_0"},
            {"candidate_id": "cand-done", "source_intent_id": "s3_1"},
        ],
        "candidate_assessments": [
            {"candidate_id": "cand-done", "intent_id": "s3_2", "verdict": "PASS"}],
        "bola_candidates": [
            {"candidate_id": "b-open", "source_intent_id": "s4_0", "status": "unassessed"},
            {"candidate_id": "b-done", "source_intent_id": "s4_1", "status": "attempted"},
        ],
        "sqli_input_queue": {"units": [
            {"template": "/a", "tested": "template", "last_verdict": "REVIEW",
             "tested_intent_ids": ["s5_0"]},
            {"template": "/b", "tested": "template", "last_verdict": "PASS",
             "tested_intent_ids": ["s5_1"]},
        ]},
    })
    out = fold_planner_ledger(payload, planning_round=25)
    full = {card["id"] for card in _rows(dict(out), is_folded=False)}
    assert {"s2_0", "s3_0", "s4_0", "s5_0"} <= full
    assert not {"s3_1", "s3_2", "s4_1", "s5_1"} & full
    # The overlay and the blocker registry of the builder pin their intents too.
    overlay = {item["id"] for item in payload["active_intent_contexts"]}
    blockers = {i for row in payload["pinned_facts"]["blockers"] for i in row["intent_ids"]}
    assert BLOCKED in blockers and (overlay | blockers) <= full


def test_sqli_template_with_several_shown_parameters_keeps_its_tested_cards():
    """`sqli_input_queue` records `tested` and `last_verdict` per path template, and
    `prompts/planner/sqli_guidance_lineage.md` tells the planner to look `tested_intent_ids` up in
    `intent_ledger` to see which parameter each intent was assigned. That is the card's label,
    which a compact row drops: while the template still shows another parameter, its tested
    cards stay full even after a PASS or FAIL. A one-parameter template has nothing to tell
    apart and folds (the allow case)."""
    payload = unfolded(long_run(24), 25)
    payload["sqli_input_queue"] = {"units": [
        {"template": "/multi", "context": "anonymous", "location": "query", "parameter": "q",
         "tested": "template", "last_verdict": "PASS", "tested_intent_ids": ["s6_1"]},
        {"template": "/multi", "context": "anonymous", "location": "query", "parameter": "sort",
         "tested": "template", "last_verdict": "PASS", "tested_intent_ids": ["s6_1"]},
        {"template": "/single", "context": "anonymous", "location": "query", "parameter": "id",
         "tested": "template", "last_verdict": "FAIL", "tested_intent_ids": ["s7_2"]},
        # The same path under another request context is another template group.
        {"template": "/single", "context": "account:alice", "location": "query",
         "parameter": "id", "tested": "template", "last_verdict": "PASS",
         "tested_intent_ids": ["s8_1"]},
    ]}
    out = dict(fold_planner_ledger(payload, planning_round=25))
    cards = {card["id"]: card for card in _rows(out, is_folded=False)}
    assert "s6_1" in cards and cards["s6_1"]["label"]
    assert not {"s7_2", "s8_1"} & set(cards)
    assert {"s7_2", "s8_1"} <= {row["id"] for row in _rows(out, is_folded=True)}


def test_fold_does_not_mutate_its_input():
    payload = unfolded(long_run(24), 25)
    before = dumps(payload)
    fold_planner_ledger(payload, planning_round=25)
    fold_planner_ledger(payload, planning_round=25, minimal=True)
    assert dumps(payload) == before


def test_folding_twice_changes_nothing():
    payload = folded(long_run(24), 25)
    assert fold_planner_ledger(payload, planning_round=25) is payload


# =========================================================================== bounded size


def test_ledger_bytes_are_bounded_across_long_runs():
    sizes, raw = {}, {}
    for rounds in (25, 50, 100):
        records = long_run(rounds)
        raw[rounds] = len(dumps(unfolded(records, rounds + 1)["intent_ledger"]).encode())
        payload = folded(records, rounds + 1)
        sizes[rounds] = len(dumps(payload["intent_ledger"]).encode()) + len(
            dumps(payload[FOLDED_SUMMARY_KEY]).encode())
        assert len(_rows(payload, is_folded=True)) <= MAX_FOLDED_ROWS
    # The unfolded ledger grows with the run; the folded view stops growing at the row cap.
    assert raw[100] > 3.5 * raw[25]
    assert sizes[25] < raw[25] * 0.6
    assert sizes[100] < raw[100] * 0.2
    assert abs(sizes[100] - sizes[50]) < 1024


def test_rows_past_the_cap_merge_into_one_rollup_row_that_keeps_the_total():
    records = long_run(100)                                 # 500 cards
    payload = folded(records, 101)
    ledger = payload["intent_ledger"]
    (rollup,) = [row for row in ledger if row.get("rollup")]
    assert ledger[0] is rollup
    assert len(_rows(payload, is_folded=True)) == MAX_FOLDED_ROWS
    assert rollup["count"] + len(ledger) - 1 == payload["intent_ledger_total"] == 500
    assert sum(rollup["end_counts"].values()) == rollup["count"]
    assert payload[FOLDED_SUMMARY_KEY]["count"] == rollup["count"] + MAX_FOLDED_ROWS
    # The newest folded rows are the ones kept by ID.
    assert max(row["round"] for row in _rows(payload, is_folded=True)) == 95


def test_minimal_rollup_counts_skipped_and_unfinished_attempts():
    payload = folded(long_run(40), 41, minimal=True)
    rollup, *individual = payload["intent_ledger"]
    assert rollup["rollup"] and rollup["skipped"] == 1
    assert rollup["end_counts"]["max_steps"] == 1
    assert rollup["count"] + len(individual) == payload[FOLDED_SUMMARY_KEY]["count"] == 200
    assert "count includes skipped and unfinished attempts" in payload[FOLDED_SUMMARY_KEY]["note"]


def test_compaction_ladder_reads_a_folded_ledger_and_keeps_its_identity():
    """The hard bound merges compact rows into a rollup row: FAIL counts survive the merge."""
    records = long_run(24)
    payload = folded(records, 25)
    result = compact_planner_payload(payload, target_tokens=1, aggressive=True, mode="reactive")
    ledger = result.payload["intent_ledger"]
    (rollup,) = [row for row in ledger if row.get("rollup")]
    cards = [row for row in ledger if not row.get("rollup")]
    assert len(cards) == 12                                  # the ladder's newest-12 tail
    assert rollup["count"] + len(cards) == result.payload["intent_ledger_total"] == 120
    assert sum(rollup["end_counts"].values()) == rollup["count"]
    kept = {row["id"] for row in cards}
    assert rollup["fail"] == sum(
        1 for r in records if r.intent_id.endswith("_2") and r.intent_id not in kept)
    assert rollup["review"] == 2 and rollup["skipped"] == 1   # s2_3 and s3_3; s6_4


# =========================================================================== stored records


def test_folded_intent_is_still_referenceable_and_disclosable():
    """Folding is a planner view: the snapshot, handoff and disclosure are the unfolded ones."""
    records = long_run(24)
    round_input, handoff, *_ = fx.issue(records, for_round=25)
    payload = dict(fold_planner_ledger(
        lineage_payload.LineagePayloadBuilder(guidance_text="@intent_lineage_guidance")
        .decide_payload(legacy_payload(25), round_input, handoff, expected_run_id=RUN,
                        round_index=25, expected_policy_id=POLICY_1_ID, open_required_work={}),
        planning_round=25))
    producer = "s8_1"
    assert producer in {row["id"] for row in _rows(payload, is_folded=True)}
    assert len(round_input.snapshot.records) == 120
    assert check_prior_intent_refs(
        context_mode=LINEAGE, round_input=round_input, handoff=handoff, expected_run_id=RUN,
        round_index=25, expected_policy_id=POLICY_1_ID, intent_id="c1", refs=[producer],
        round_intent_ids=frozenset(), consumer_profile="general",
        consumer_has_private_inputs=False,
    ) == ()
    disclosure = disclose_prior_intent(
        round_input, handoff, expected_run_id=RUN, consumer_round_index=25,
        expected_policy_id=POLICY_1_ID, producer_intent_id=producer,
        consumer_profile="general", consumer_has_private_inputs=False,
    )
    assert disclosure.view is not None
    assert (disclosure.view.intent_id, disclosure.view.round_index) == (producer, 8)


def test_restated_fold_constants_equal_the_builder_values():
    assert ledger_folding._FINDING_FOLD_KEYS == lineage_payload._FINDING_FOLD_KEYS
    assert ledger_folding._FINDINGS_FOLDED_KEY == lineage_payload._FINDINGS_FOLDED_KEY
    assert ledger_folding._DECISION_FOLD_MARK == lineage_payload._DECISION_FOLD_MARK


# =========================================================================== minimal mode


def test_minimal_mode_folds_every_card_and_keeps_objective_accounts_queues_and_blockers():
    records = long_run(24)
    legacy = legacy_payload(25, decisions=[
        {"round_index": r, "action": "continue", "summary": "prose " * 80,
         "intent_ids": [f"s{r}_0"]} for r in range(20, 25)])
    legacy["findings"] = [{"check": "xss", "verdict": "FAIL", "title": "t", "target": "u",
                           "rationale": "long rationale " * 40, "reason_code": "R_FAIL"}]
    before = build(records, 25, legacy)
    payload = dict(fold_planner_ledger(before, planning_round=25, minimal=True))
    assert len(_rows(payload, is_folded=True)) + sum(
        row["count"] for row in payload["intent_ledger"] if row.get("rollup")) == 120
    assert not _rows(payload, is_folded=False)
    assert payload[FOLDED_SUMMARY_KEY]["minimal"] is True
    assert payload[FOLDED_SUMMARY_KEY]["full_rounds"] == 0
    # Unresolved state is still named on its compact row.
    rows = {row["id"]: row for row in _rows(payload, is_folded=True)}
    assert rows[NOT_CLEAN]["vis"] == "not_clean" and rows[NOT_CLEAN]["end"] == "max_steps"
    assert rows[SKIPPED]["skip"] and rows[REVIEW_OPEN]["review"] == 1
    summary = payload[FOLDED_SUMMARY_KEY]
    assert summary["count"] == 120
    assert "count includes skipped and unfinished attempts" in summary["note"]
    assert "That work ran" not in summary["note"]
    # The overlay moves to its omitted counts; its total is not rewritten.
    assert before["active_intent_contexts"] and payload["active_intent_contexts"] == []
    omitted = payload["active_intent_contexts_omitted"]
    assert sum(omitted[key] for key in ("o4", "o3", "o1_latest", "o1_older", "o2")) == (
        payload["active_intent_contexts_total"]) == before["active_intent_contexts_total"]
    # Kept as they were: objective, accounts, blockers, queues and budgets.
    for key in ("objective", "scope", "round_index", "remaining_budgets", "discovered_assets",
                "lineage_unresolved", "pinned_facts"):
        assert payload[key] == before[key], key
    assert payload["pinned_facts"]["blockers"]
    # History prose is cut; structured identifiers stay.
    assert payload["findings"] == [
        {"check": "xss", "verdict": "FAIL", "title": "t", "target": "u", "reason_code": "R_FAIL"}]
    assert payload["findings_folded"] == 1
    assert [d["summary"] for d in payload["prior_decisions"]] == ["...[folded]"] * 5
    assert [d["intent_ids"] for d in payload["prior_decisions"]] == [
        [f"s{r}_0"] for r in range(20, 25)]
    assert list(payload).index("findings_folded") == list(payload).index("findings") + 1
    assert len(dumps(payload)) < len(dumps(before)) * 0.5


# =========================================================================== refusal classifier


def _provider_error(code: str) -> Exception:
    error = RuntimeError("provider rejected the request")
    error.code = code  # type: ignore[attr-defined]
    return error


def _chained(error: BaseException, cause: BaseException) -> BaseException:
    error.__cause__ = cause
    return error


@pytest.mark.parametrize(("error", "expected"), [
    (PlannerRefusalError("planner decision did not finish normally: refusal"), True),
    (_chained(PlannerError("retry failed"), PlannerRefusalError("refused")), True),
    (_chained(PlannerError("planning model failed: x"),
              _chained(ModelError("Error code: 400"), _provider_error("content_filter"))), True),
    (_chained(PlannerError("planning model failed: x"),
              ModelError("400 The response was filtered: content management policy")), True),
    # Not refusals: transient, context limit, time budget, validation, unrelated provider code.
    (_chained(PlannerError("planning model failed: x"),
              ModelError("content_filter service unavailable", retryable=True)), False),
    (_chained(PlannerError("planning model failed: x"),
              ModelContextLimitError("prompt is too long", provider_code="content_filter")),
     False),
    (_chained(PlannerError("x"), DeadlineExceeded("time budget refused the model call")), False),
    (PlannerError("planner decision is not valid JSON"), False),
    (_chained(PlannerError("planning model failed: x"),
              _chained(ModelError("Error code: 401"), _provider_error("invalid_api_key"))), False),
])
def test_is_model_refusal(error, expected):
    assert is_model_refusal(error) is expected


def test_is_model_refusal_stops_on_a_cause_cycle():
    first, second = PlannerError("a"), PlannerError("b")
    first.__cause__, second.__cause__ = second, first
    assert is_model_refusal(first) is False


# =========================================================================== engine: retry

REFUSAL = ModelResponse(Message("assistant", ""), FinishReason.REFUSAL)


class RefusingPlanner(RoundPlanner):
    """Refuses a decide call of `refuse_round` while `refuses(payload)` is true; every decide
    payload is recorded per round in call order."""

    def __init__(self, rounds, refuse_round: int, refuses, error: Exception | None = None):
        super().__init__(rounds)
        self.refuse_round, self.refuses, self.error = refuse_round, refuses, error
        self.decides: dict[int, list[dict[str, Any]]] = {}

    def complete(self, messages, tools):
        payload = _user_payload(messages)
        round_index = payload.get("round_index") if payload else None
        if round_index is not None:
            self.decides.setdefault(round_index, []).append(payload)
            if round_index == self.refuse_round and self.refuses(payload):
                with self._lock:
                    self.calls.append((list(messages), list(tools)))
                if self.error is not None:
                    raise self.error
                return REFUSAL
        return super().complete(messages, tools)


def _is_full_view(payload: dict[str, Any]) -> bool:
    return not payload.get(FOLDED_SUMMARY_KEY, {}).get("minimal", False)


def _run(model: RoundPlanner, *, mode: str = LINEAGE, **constraints: Any):
    planner = Planner(model, _registry(), snapshot=load_snapshot())
    worker = ScriptWorker()
    engine = ExplorationEngine(
        planner, worker, lineage_host=fx.FakeLineageHost() if mode == LINEAGE else None,
        document_reader=lambda _id, _digest: "doc text", assurance_policy=AssurancePolicy(),
    )
    values: dict[str, Any] = dict(
        max_rounds=max(model.rounds) + 1, max_total_steps=400, max_total_intents=200,
        max_total_tool_calls=400, max_intents_per_round=8, max_run_seconds=None,
        context_mode=mode, max_consecutive_planner_errors=0,
    )
    values.update(constraints)
    spec = ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(**values),
    )
    events: list[Any] = []
    result = engine.run(spec, run_id=RUN, on_event=events.append)
    return result, events, worker


def _fill(rounds: int) -> dict[int, list[dict[str, Any]]]:
    return {r: [_intent(f"fill{r}", target=f"{TARGET}/api/f{r}")] for r in range(1, rounds + 1)}


def _retries(events) -> list[Any]:
    return [e for e in events if e.event == GUARD and e.data.get("kind") == RETRY_KIND]


def test_engine_run_past_the_window_sends_the_folded_ledger():
    model = RoundPlanner(_fill(9))
    _run(model)
    for round_index in range(1, LEDGER_FULL_ROUNDS + 2):
        assert FOLDED_SUMMARY_KEY not in model.payloads[round_index], round_index
    payload = model.payloads[9]                       # rounds 1-8 ran; rounds 4-8 are recent
    assert [row["id"] for row in _rows(payload, is_folded=True)] == ["fill1", "fill2", "fill3"]
    assert [card["id"] for card in _rows(payload, is_folded=False)] == [
        f"fill{r}" for r in range(4, 9)]
    assert payload[FOLDED_SUMMARY_KEY]["count"] == 3
    assert payload["intent_ledger_total"] == 8


def test_refusal_triggers_exactly_one_minimal_retry_and_the_run_continues():
    model = RefusingPlanner(_fill(9), 8, _is_full_view)
    result, events, worker = _run(model)
    first, second = model.decides[8]
    assert _is_full_view(first) and not _is_full_view(second)
    # The retry carries the same run state in its minimal form.
    assert second["objective"] == first["objective"]
    assert second["intent_ledger_total"] == first["intent_ledger_total"] == 7
    assert [row["id"] for row in second["intent_ledger"]] == [f"fill{r}" for r in range(1, 8)]
    assert all(row.get("folded") is True for row in second["intent_ledger"])
    assert second["active_intent_contexts"] == []
    assert len(json.dumps(second)) < len(json.dumps(first))
    # One audit event, and the round's work ran: the refusal did not end the run.
    (event,) = _retries(events)
    assert event.round_index == 8 and event.data["retrying"] is True
    assert event.data["payload_chars_after"] < event.data["payload_chars_before"]
    assert "refusal" in event.data["error"]
    assert "fill8" in worker.started and "fill9" in worker.started
    assert result.stop_reason is not EngineStopReason.PLANNER_ERROR
    # The next round is back to the windowed view.
    assert all(_is_full_view(payload) for payload in model.decides[9])


def test_refusal_of_the_minimal_retry_ends_the_round_without_a_third_call():
    model = RefusingPlanner(_fill(9), 8, lambda payload: True)
    result, events, worker = _run(model)
    assert len(model.decides[8]) == 2 and 9 not in model.decides
    assert len(_retries(events)) == 1
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR
    assert "refusal" in (result.error or "")
    assert "fill8" not in worker.started


def test_provider_content_filter_error_is_retried_the_same_way():
    error = ModelError("Error code: 400 - request blocked")
    error.__cause__ = _provider_error("content_filter")
    model = RefusingPlanner(_fill(9), 8, _is_full_view, error=error)
    result, events, worker = _run(model)
    assert len(model.decides[8]) == 2 and len(_retries(events)) == 1
    assert "fill8" in worker.started
    assert result.stop_reason is not EngineStopReason.PLANNER_ERROR


def test_other_model_failure_is_not_retried_with_a_minimal_payload():
    model = RefusingPlanner(_fill(9), 8, _is_full_view,
                            error=ModelError("Error code: 401 - bad key"))
    result, events, _worker = _run(model)
    assert len(model.decides[8]) == 1 and not _retries(events)
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR


def test_no_minimal_retry_without_a_planner_step_left():
    model = RefusingPlanner(_fill(9), 8, _is_full_view)
    result, events, _worker = _run(model, max_planner_steps_per_round=1)
    assert len(model.decides[8]) == 1 and not _retries(events)
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR


def test_legacy_mode_has_no_fold_and_no_minimal_retry():
    plain = RoundPlanner(_fill(9))
    _run(plain, mode=LEGACY)
    for payload in plain.payloads.values():
        assert FOLDED_SUMMARY_KEY not in payload and "intent_ledger" not in payload
    assert len(plain.payloads[9]["prior_summaries"]) == 8
    refusing = RefusingPlanner(_fill(9), 8, lambda payload: True)
    result, events, _worker = _run(refusing, mode=LEGACY)
    assert len(refusing.decides[8]) == 1 and not _retries(events)
    assert result.stop_reason is EngineStopReason.PLANNER_ERROR


# =========================================================================== archive


def _refusal_part() -> list[dict[str, Any]]:
    return [{"type": "message", "role": "assistant",
             "content": [{"type": "refusal", "refusal": "I can't help with that."}]}]


def test_minimal_retry_is_recorded_in_the_run_archive(tmp_path: Path):
    """`Harness.run_iterative` with a Responses-API refusal part on the first decide call of
    round 4: the guard event is read back from the closed run.sqlite3."""
    rounds = _fill(4)
    requests: dict[int, list[dict[str, Any]]] = {}
    lock = threading.Lock()

    def planner_transport(request):
        payload = _user_payload(json.loads(request.content)["input"])
        round_index = payload.get("round_index") if payload else None
        if round_index is None:
            return _http(_message("synthesis"))
        with lock:
            requests.setdefault(round_index, []).append(payload)
        if round_index == 4 and _is_full_view(payload):
            return _http(_refusal_part())
        intents = rounds.get(round_index)
        return _http(_message(COMPLETE if intents is None else _continue(intents)))

    def worker_transport(request):
        return _http(_message("worker observation " * 120))

    store = TransactionStore()
    tools = default_tools(
        store, ToolLimits(),
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})))
    out = tmp_path / "runs"
    out.mkdir()
    harness = Harness(
        HarnessConfig(policy=PolicyConfig(allowed_hosts=(HOST,)), log_dir=out),
        model=_recording_model(worker_transport, "worker-m"), tools=tools, store=store)
    spec = ObjectiveSpec(
        "Assess the target", scope=ScopeSpec(allowed_hosts=(HOST,), target_urls=(TARGET + "/",)),
        constraints=RunConstraints(context_mode=LINEAGE, max_rounds=5),
    )
    result = harness.run_iterative(
        spec, planner_model=_recording_model(planner_transport, "planner-m"))
    assert len(requests[4]) == 2 and not _is_full_view(requests[4][1])
    assert 5 in requests                                   # the run went on after the retry
    archive = Path(result.events_path).parent / "run.sqlite3"
    rows = [
        event for event in RunDB(archive).events(result.run_id, after=0, limit=10_000)
        if event["event"] == GUARD and event["data"].get("kind") == RETRY_KIND
    ]
    (row,) = rows
    assert row["round_index"] == 4 and row["data"]["retrying"] is True
    assert row["data"]["scope"] == "planner" and row["data"]["attempt"] == 1
