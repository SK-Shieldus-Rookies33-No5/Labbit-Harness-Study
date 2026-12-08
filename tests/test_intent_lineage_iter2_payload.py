"""Iteration 2 contract tests: lineage decide-payload folding and static guidance hoisting.

Mythos Iteration 1 design, section 5 rows 2-4 (the Iteration 2 brief of task_07742662df75):

* row 2: the static `*_guidance` keys move from the volatile tail of the user payload to just
  before `intent_lineage_guidance`, so they join the byte-stable prefix (I9);
* row 3: `findings` keeps FAIL rows and rows of the last two rounds in full and folds older
  PASS / REVIEW rows to compact metadata, counted by `findings_folded`;
* row 4: `prior_decisions` keeps the last three summaries in full and cuts older ones to 300
  characters plus `...[folded]`.

Expected values are written out by hand from the brief (key tuples, thresholds, the fold mark)
or come from the committed Wave 1 legacy fixtures; none is derived from the builder under test.
`intent_ledger` must stay uncapped and append-only (explicit user constraint), and the legacy
payload (I1) must keep its recorded bytes.
"""

from __future__ import annotations

import copy
import json
from typing import Any

import lineage_fakes as fx
import pytest

from base_harness.context_compaction import compact_planner_payload
from base_harness.intent_context import POLICY_1
from base_harness.planner import iterative
from base_harness.planner.lineage_payload import LINEAGE_SEGMENT_KEYS, LineagePayloadBuilder
from base_harness.types import EvidenceRef, Finding, Verdict

GUIDANCE = "@intent_lineage_guidance"
BUILDER = LineagePayloadBuilder(GUIDANCE)
RUN = fx.RUN_ID

# The brief, verbatim.
HOISTED = ("bola_guidance", "xss_guidance", "sqli_guidance", "file_download_guidance",
           "oracle_guidance", "login_guidance")
FOLD_KEYS = ("vulnerability_id", "id", "check", "verdict", "title", "target", "reason_code",
             "assurance_tier", "status", "intent_id", "source_intent_id", "worker_run_id",
             "call_ids", "evidence_ids")
FOLD_MARK = "...[folded]"


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def build(records, for_round: int, legacy: dict[str, Any], *, decide: bool = True,
          host: fx.FakeLineageHost | None = None) -> dict[str, Any]:
    round_input, handoff, *_ = fx.issue(records, for_round=for_round, host=host)
    method = BUILDER.decide_payload if decide else BUILDER.finalize_payload
    return method(
        legacy, round_input, handoff, expected_run_id=RUN, round_index=for_round,
        expected_policy_id=POLICY_1.policy_id, open_required_work={},
    )


def records_through(last_round: int) -> tuple:
    """One record per round 1..last_round: intent `s{r}_0`, worker `w-{r}-0`."""
    return tuple(fx.synthetic_record(r, 0) for r in range(1, last_round + 1))


def finding_row(round_index: int, verdict: Verdict, n: int = 0) -> dict[str, Any]:
    """A planner `findings` row exactly as the legacy builder projects a Finding."""
    finding = Finding(
        check="xss", verdict=verdict, title=f"title r{round_index} #{n}",
        target=f"{fx.ORIGIN}/api/r{round_index}/{n}", rationale="long rationale " * 40,
        evidence=(EvidenceRef(call_id=f"c{round_index}_{n}_a", note="n", field="/f", quote="q"),
                  EvidenceRef(call_id=f"c{round_index}_{n}_b")),
        remediation="fix it", reason_code=f"XSS_{verdict.value}",
        missing_evidence=("more " * 30,), limitations=("limit " * 30,),
        next_checks=("next " * 30,),
    )
    return iterative._planner_findings([finding])[0]


def summary_entry(round_index: int, rows: list[dict[str, Any]], *,
                  intent_id: str | None = None) -> dict[str, Any]:
    return {
        "intent_id": intent_id or f"s{round_index}_0",
        "worker_run_id": f"w-{round_index}-0",
        "round_index": round_index,
        "final_text": "done",
        "findings": copy.deepcopy(rows),
    }


def legacy_payload(round_index: int, *, findings=(), summaries=(), decisions=(),
                   guidance: dict[str, str] | None = None) -> dict[str, Any]:
    """The legacy decide key order of `build_decision_messages` (run-invariant keys, the
    history, the volatile keys, then the domain guidance at the tail)."""
    payload: dict[str, Any] = {
        "objective": "find the bugs",
        "scope": {"allowed_hosts": ["bank.example"]},
        "metadata": {},
        "document_inputs": {},
        "configured_credential_ids": ["alice"],
        "prior_summaries": list(summaries),
        "prior_decisions": list(decisions),
        "executed_intent_ids": [s["intent_id"] for s in summaries],
        "findings": list(findings),
        "round_index": round_index,
        "remaining_budgets": {"rounds": 60 - round_index},
        "discovered_assets": [f"{fx.ORIGIN}/a{n}" for n in range(round_index)],
        "candidate_guidance": "Do not retry failed_candidates unchanged.",
        "exploration_graph": {"nodes": round_index},
    }
    payload.update(guidance or {})
    return payload


GUIDANCE_TEXT = {key: f"{key} text: " + ("static domain guidance. " * 300) for key in HOISTED}


def common_prefix(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b, strict=False):
        if x != y:
            break
        n += 1
    return n


def legacy_order_splice(payload: dict[str, Any]) -> dict[str, Any]:
    """The pre-Iteration-2 key order of the same payload (section 6.1 unamended): the hoisted
    keys go back to the tail in their legacy order."""
    out = {k: v for k, v in payload.items() if k not in HOISTED}
    out.update({k: payload[k] for k in HOISTED if k in payload})
    return out


# =========================================================================== row 2: hoisting


def test_guidance_is_hoisted_before_the_lineage_segment_in_tuple_order():
    # The legacy tail order deliberately differs from the hoist order.
    tail = {k: GUIDANCE_TEXT[k] for k in reversed(HOISTED)}
    legacy = legacy_payload(5, guidance=tail)
    before = copy.deepcopy(legacy)
    payload = build(records_through(4), 5, legacy)
    assert legacy == before                                             # never mutated
    keys = list(payload)
    assert keys[:5] == ["objective", "scope", "metadata", "document_inputs",
                        "configured_credential_ids"]
    assert keys[5:11] == list(HOISTED)
    assert keys[11:20] == list(LINEAGE_SEGMENT_KEYS)
    assert keys.index("intent_ledger") > keys.index("login_guidance")
    for key in HOISTED:
        assert payload[key] == GUIDANCE_TEXT[key]
    # Nothing hoisted is left in the tail; non-static guidance keys keep their place.
    assert keys[20:] == ["prior_decisions", "findings", "round_index", "remaining_budgets",
                         "discovered_assets", "candidate_guidance", "exploration_graph"]


def test_only_present_guidance_keys_are_hoisted_and_values_are_copies():
    value = {"nested": ["static"]}                     # a non-string value must be deep-copied
    legacy = legacy_payload(3, guidance={"login_guidance": "L", "xss_guidance": value,
                                         "bola_coverage_guidance": "per-run ledger text"})
    payload = build(records_through(2), 3, legacy)
    keys = list(payload)
    at = keys.index("intent_lineage_guidance")
    assert keys[at - 2: at] == ["xss_guidance", "login_guidance"]
    assert keys[-1] == "bola_coverage_guidance"                         # not in the hoist set
    payload["xss_guidance"]["nested"].append("mutated")
    assert value == {"nested": ["static"]}


def test_finalize_payload_hoists_too():
    legacy = {"objective": "o", "scope": {}, "metadata": {}, "mode": "finalize",
              "remaining_steps": 1, "prior_summaries": [], "findings": [],
              "sqli_guidance": "S"}
    payload = build(records_through(2), 3, legacy, decide=False)
    keys = list(payload)
    assert keys[keys.index("intent_lineage_guidance") - 1] == "sqli_guidance"


def test_hoisting_extends_the_cross_round_byte_identical_prefix_by_the_guidance():
    guidance = {k: GUIDANCE_TEXT[k] for k in HOISTED}
    r5 = build(records_through(4), 5, legacy_payload(5, guidance=guidance))
    r6 = build(records_through(5), 6, legacy_payload(6, guidance=guidance))
    hoisted_prefix = common_prefix(dumps(r5), dumps(r6))
    old_prefix = common_prefix(dumps(legacy_order_splice(r5)), dumps(legacy_order_splice(r6)))
    guidance_bytes = sum(len(dumps({k: v})) - 2 for k, v in guidance.items())   # "k": v
    assert guidance_bytes > 40_000
    # The whole guidance now sits inside the shared prefix ...
    assert hoisted_prefix - old_prefix >= guidance_bytes
    # ... which runs through every R5 ledger card (append-only ledger, I9).
    r5_text = dumps(r5)
    ledger_end = r5_text.index('"intent_ledger": ') + len('"intent_ledger": ') + len(
        dumps(r5["intent_ledger"])) - 1                                 # without the "]"
    assert hoisted_prefix >= ledger_end
    assert r6["intent_ledger"][: len(r5["intent_ledger"])] == r5["intent_ledger"]


# =========================================================================== row 3: findings


def _round10_case():
    rows: dict[str, dict[str, Any]] = {}
    summaries = []
    for r in range(1, 10):
        own = [finding_row(r, Verdict.PASS), finding_row(r, Verdict.REVIEW, 1)]
        if r == 1:
            own.append(finding_row(1, Verdict.FAIL, 2))
        for row in own:
            rows[f"{row['verdict']}@{r}#{row['title'][-1]}"] = row
        summaries.append(summary_entry(r, own))
    orphan = finding_row(2, Verdict.REVIEW, 7)                # claimed by no summary
    unrecorded = finding_row(3, Verdict.PASS, 8)              # owner intent has no record
    summaries.append(summary_entry(3, [unrecorded], intent_id="r3_not_in_snapshot"))
    findings = [*rows.values(), orphan, unrecorded]
    return findings, summaries, orphan, unrecorded


def test_findings_fold_older_pass_and_review_rows_at_round_10():
    findings, summaries, orphan, unrecorded = _round10_case()
    legacy = legacy_payload(10, findings=findings, summaries=summaries)
    before = copy.deepcopy(legacy)
    payload = build(records_through(9), 10, legacy)
    assert legacy == before
    out = payload["findings"]
    assert len(out) == len(findings)                                   # nothing dropped
    folded = 0
    for original, row in zip(findings, out, strict=True):
        r = int(original["target"].rsplit("/r", 1)[1].split("/")[0])
        if original is orphan or original is unrecorded:
            assert row == original                                     # unknown -> full
        elif original["verdict"] == "FAIL":
            assert row == original                                     # never folded
        elif r >= 8:
            assert row == original                                     # R8-R9 full
        else:
            folded += 1
            # Iteration 3: the unique owning summary's IDs are stamped at their fold position.
            assert list(row) == ["check", "verdict", "title", "target", "reason_code",
                                 "intent_id", "worker_run_id", "call_ids"]
            assert all(key in FOLD_KEYS for key in row)
            assert (row["intent_id"], row["worker_run_id"]) == (f"s{r}_0", f"w-{r}-0")
            for key in ("check", "verdict", "title", "target", "reason_code"):
                assert row[key] == original[key]
            assert row["call_ids"] == [ref["call_id"] for ref in original["evidence"]]
    assert folded == 14                                                # R1-R7, PASS + REVIEW
    assert payload["findings_folded"] == 14
    keys = list(payload)
    assert keys[keys.index("findings") + 1] == "findings_folded"


def test_folded_rows_keep_existing_summary_keys_in_order_and_row_owner_wins():
    row = finding_row(1, Verdict.PASS)
    row.update({"intent_id": "s1_0", "status": "open", "call_ids": ["explicit"],
                "evidence_ids": ["e1"], "vulnerability_id": "v1"})
    legacy = legacy_payload(10, findings=[row], summaries=[])          # owner from the row
    payload = build(records_through(9), 10, legacy)
    assert payload["findings"] == [{
        "vulnerability_id": "v1", "check": "xss", "verdict": "PASS",
        "title": row["title"], "target": row["target"], "reason_code": "XSS_PASS",
        "status": "open", "intent_id": "s1_0", "call_ids": ["explicit"],
        "evidence_ids": ["e1"],
    }]
    assert payload["findings_folded"] == 1


def test_ambiguous_single_occurrence_is_kept_full_and_not_counted():
    """Astra Iter2 P1: the run state appends every occurrence (engine/run_state.py), so one
    top-level row reported by two summaries cannot be attributed; a supplied round-1 summary
    must not let a round-9 row fold at round 10."""
    row = finding_row(1, Verdict.REVIEW)
    legacy = legacy_payload(10, findings=[row],
                            summaries=[summary_entry(1, [row]), summary_entry(9, [row])])
    payload = build(records_through(9), 10, legacy)
    assert payload["findings"] == [row]
    assert "findings_folded" not in payload
    # Paired control: an unambiguous old row beside it still folds, and only it is counted.
    other = finding_row(2, Verdict.PASS, 1)
    legacy = legacy_payload(10, findings=[row, other],
                            summaries=[summary_entry(1, [row]), summary_entry(2, [other]),
                                       summary_entry(9, [row])])
    payload = build(records_through(9), 10, legacy)
    assert payload["findings"][0] == row
    assert "rationale" not in payload["findings"][1]
    assert payload["findings_folded"] == 1
    # A single recent reporter keeps its row full (no ambiguity, recent round).
    legacy = legacy_payload(10, findings=[row], summaries=[summary_entry(9, [row])])
    payload = build(records_through(9), 10, legacy)
    assert payload["findings"] == [row] and "findings_folded" not in payload


def test_two_identical_occurrences_with_two_reporters_pair_in_execution_order():
    row = finding_row(1, Verdict.REVIEW)
    legacy = legacy_payload(10, findings=[row, copy.deepcopy(row)],
                            summaries=[summary_entry(1, [row]), summary_entry(9, [row])])
    payload = build(records_through(9), 10, legacy)
    older, recent = payload["findings"]
    assert "rationale" not in older                                    # R1 occurrence folded
    assert older["call_ids"] == [ref["call_id"] for ref in row["evidence"]]
    assert recent == row                                               # R9 occurrence full
    assert payload["findings_folded"] == 1


def test_underclaimed_identical_occurrences_are_kept_full_and_unstamped():
    """Astra Iter3 P1: two identical top-level occurrences, a round-1 summary that lists neither
    and a round-2 summary that claims one. Either worker may have emitted either occurrence, so
    a positional pairing would stamp `s2_0` / `w-2-0` on a row the round-1 worker may own:
    both stay full and unstamped and nothing is counted."""
    row = finding_row(1, Verdict.REVIEW)
    legacy = legacy_payload(10, findings=[row, copy.deepcopy(row)],
                            summaries=[summary_entry(1, []), summary_entry(2, [row])])
    before = copy.deepcopy(legacy)
    payload = build(records_through(9), 10, legacy)
    assert legacy == before
    assert dumps(payload["findings"]) == dumps([row, row])
    assert all("intent_id" not in out and "worker_run_id" not in out
               for out in payload["findings"])
    assert "findings_folded" not in payload
    # Paired positive control: equal counts pair in execution order, fold and stamp each.
    legacy = legacy_payload(10, findings=[row, copy.deepcopy(row)],
                            summaries=[summary_entry(1, [row]), summary_entry(2, [row])])
    payload = build(records_through(9), 10, legacy)
    assert payload["findings_folded"] == 2
    assert [(out["intent_id"], out["worker_run_id"]) for out in payload["findings"]] == [
        ("s1_0", "w-1-0"), ("s2_0", "w-2-0")]
    assert all(list(out) == STAMPED_ORDER for out in payload["findings"])


@pytest.mark.parametrize(("aliases", "expected"), [
    # Conflicting aliases: the row contradicts itself, kept full and unstamped.
    ({"intent_id": "s1_0", "source_intent_id": "s9_0"}, None),
    # Matching aliases: folds, only the missing worker is stamped.
    ({"intent_id": "s1_0", "source_intent_id": "s1_0"},
     {"intent_id": "s1_0", "source_intent_id": "s1_0", "worker_run_id": "w-1-0"}),
    # Source-only alias: folds, no second intent key, worker stamped.
    ({"source_intent_id": "s1_0"}, {"source_intent_id": "s1_0", "worker_run_id": "w-1-0"}),
])
def test_conflicting_intent_aliases_are_unresolved(aliases, expected):
    """Astra Iter3 P2: a row naming `intent_id` and `source_intent_id` with different values,
    embedded in the round-1 summary, must not fold at round 10 nor gain `w-1-0`."""
    row = {**finding_row(1, Verdict.PASS), **aliases}
    legacy = legacy_payload(10, findings=[row], summaries=[summary_entry(1, [row])])
    before = copy.deepcopy(legacy)
    payload = build(records_through(9), 10, legacy)
    assert legacy == before
    if expected is None:
        assert dumps(payload["findings"]) == dumps([row])
        assert "worker_run_id" not in payload["findings"][0]
        assert "findings_folded" not in payload
        return
    folded = payload["findings"][0]
    assert payload["findings_folded"] == 1
    assert "rationale" not in folded
    assert {k: folded[k] for k in ("intent_id", "source_intent_id", "worker_run_id")
            if k in folded} == expected
    assert [k for k in folded if k in FOLD_KEYS] == [k for k in FOLD_KEYS if k in folded]


@pytest.mark.parametrize("where", ["row", "owner"])
def test_conflicting_worker_run_id_is_unresolved(where):
    """Astra Iter2 P1: a named worker that no record of the intent carries must not fall back
    to the intent's other attempts."""
    def case(worker: str) -> dict[str, Any]:
        row = finding_row(1, Verdict.PASS)
        summary = summary_entry(1, [])
        if where == "row":
            row.update({"intent_id": "s1_0", "worker_run_id": worker})
        else:
            summary["worker_run_id"] = worker
        summary["findings"] = [copy.deepcopy(row)]
        return legacy_payload(10, findings=[row], summaries=[summary])

    conflicting = case("w-unknown")
    payload = build(records_through(9), 10, conflicting)
    assert payload["findings"] == conflicting["findings"]              # kept full
    assert "findings_folded" not in payload
    matching = build(records_through(9), 10, case("w-1-0"))            # paired allow case
    assert matching["findings_folded"] == 1
    assert "rationale" not in matching["findings"][0]


@pytest.mark.parametrize(("summary_worker", "folds"), [
    ("w-1-0", True),                     # agrees with the row: folds
    ("w-9-0", False),                    # another intent's worker: contradiction
    ("w-unknown", False),                # absent from the snapshot: contradiction
])
def test_row_worker_contradicting_the_owner_that_supplies_its_intent_is_unresolved(
        summary_worker, folds):
    """Astra Iter2 R2 P1: a row that takes its intent from the owning summary must not ignore
    that summary's worker. When the row names `worker_run_id` and the summary names another,
    the attribution is contradicted, so the row stays full and is not counted."""
    row = finding_row(1, Verdict.PASS)
    row["worker_run_id"] = "w-1-0"                                     # no intent on the row
    assert "intent_id" not in row and "source_intent_id" not in row
    summary = summary_entry(1, [row], intent_id="s1_0")
    summary["worker_run_id"] = summary_worker
    legacy = legacy_payload(10, findings=[row], summaries=[summary])
    before = copy.deepcopy(legacy)
    payload = build(records_through(9), 10, legacy)
    assert legacy == before
    if folds:
        assert payload["findings_folded"] == 1
        assert "rationale" not in payload["findings"][0]
        assert payload["findings"][0]["worker_run_id"] == "w-1-0"
    else:
        assert payload["findings"] == [row]                            # kept full
        assert "findings_folded" not in payload


@pytest.mark.parametrize(("summary_intent", "folds"), [("s1_0", True), ("s2_0", False)])
def test_row_intent_contradicting_the_owner_intent_is_unresolved(summary_intent, folds):
    """Paired guard for the intent half of the same rule: a row and its owner naming different
    intents is a contradiction even when the row's own intent would resolve to an old round."""
    row = finding_row(1, Verdict.PASS)
    row["intent_id"] = "s1_0"
    summary = summary_entry(1, [row], intent_id=summary_intent)
    del summary["worker_run_id"]                                       # isolate the intent rule
    payload = build(records_through(9), 10,
                    legacy_payload(10, findings=[row], summaries=[summary]))
    if folds:
        assert payload["findings_folded"] == 1
        assert "rationale" not in payload["findings"][0]
    else:
        assert payload["findings"] == [row]
        assert "findings_folded" not in payload


@pytest.mark.parametrize("planning_round", [2, 3])
def test_findings_are_untouched_within_the_first_rounds(planning_round):
    rows = [finding_row(1, Verdict.PASS), finding_row(1, Verdict.REVIEW, 1)]
    legacy = legacy_payload(planning_round, findings=rows, summaries=[summary_entry(1, rows)])
    payload = build(records_through(planning_round - 1), planning_round, legacy)
    assert payload["findings"] == rows
    assert "findings_folded" not in payload


def test_round_4_folds_only_round_1():
    rows = [finding_row(r, Verdict.PASS) for r in (1, 2, 3)]
    legacy = legacy_payload(4, findings=rows,
                            summaries=[summary_entry(r, [rows[r - 1]]) for r in (1, 2, 3)])
    payload = build(records_through(3), 4, legacy)
    assert payload["findings_folded"] == 1
    assert payload["findings"][1:] == rows[1:]
    assert "rationale" not in payload["findings"][0]


def test_finalize_payload_does_not_fold_findings_or_decisions():
    findings, summaries, *_ = _round10_case()
    decisions = [{"round_index": r, "action": "continue", "summary": "x" * 500,
                  "intent_ids": []} for r in range(1, 10)]
    legacy = {"objective": "o", "scope": {}, "metadata": {}, "mode": "finalize",
              "remaining_steps": 1, "prior_summaries": summaries, "prior_decisions": decisions,
              "findings": findings}
    payload = build(records_through(9), 10, legacy, decide=False)
    assert payload["findings"] == findings and "findings_folded" not in payload
    assert payload["prior_decisions"] == decisions


# =========================================================================== Iter3: owner stamp
# Mythos Iteration 3 design, S3 3b: a folded row gains its one unambiguous, non-conflicting
# owner's `intent_id` / `worker_run_id` at their `FOLD_KEYS` position; never an ID whose
# record is a tombstone or that the exclusion state refuses; full rows are never touched.

STAMPED_ORDER = ["check", "verdict", "title", "target", "reason_code", "intent_id",
                 "worker_run_id", "call_ids"]


def test_folded_row_is_stamped_with_its_unique_owner_and_full_rows_keep_their_bytes():
    old, recent, fail = (finding_row(1, Verdict.PASS), finding_row(9, Verdict.REVIEW),
                         finding_row(2, Verdict.FAIL))
    legacy = legacy_payload(10, findings=[old, recent, fail],
                            summaries=[summary_entry(1, [old]), summary_entry(2, [fail]),
                                       summary_entry(9, [recent])])
    before = copy.deepcopy(legacy)
    payload = build(records_through(9), 10, legacy)
    assert legacy == before
    stamped, full_recent, full_fail = payload["findings"]
    assert stamped == {
        "check": "xss", "verdict": "PASS", "title": old["title"], "target": old["target"],
        "reason_code": "XSS_PASS", "intent_id": "s1_0", "worker_run_id": "w-1-0",
        "call_ids": ["c1_0_a", "c1_0_b"],
    }
    assert list(stamped) == STAMPED_ORDER
    assert payload["findings_folded"] == 1
    # Full rows: byte-identical to the legacy rows, owner keys not added.
    assert dumps(full_recent) == dumps(recent) and dumps(full_fail) == dumps(fail)
    assert "intent_id" not in full_recent and "worker_run_id" not in full_fail


def test_payload_without_folds_keeps_its_findings_bytes():
    rows = [finding_row(8, Verdict.PASS), finding_row(9, Verdict.REVIEW),
            finding_row(1, Verdict.FAIL)]
    legacy = legacy_payload(10, findings=rows,
                            summaries=[summary_entry(8, [rows[0]]), summary_entry(9, [rows[1]]),
                                       summary_entry(1, [rows[2]])])
    payload = build(records_through(9), 10, legacy)
    assert "findings_folded" not in payload
    assert dumps(payload["findings"]) == dumps(rows)


@pytest.mark.parametrize(("row_keys", "summary_drop", "expected"), [
    # The row already names the worker: only the intent is stamped.
    ({"worker_run_id": "w-1-0"}, (), {"intent_id": "s1_0", "worker_run_id": "w-1-0"}),
    # The row names its intent as source_intent_id: no second intent key, worker stamped.
    ({"source_intent_id": "s1_0"}, (), {"source_intent_id": "s1_0", "worker_run_id": "w-1-0"}),
    # The owner names no worker: only its intent is stamped.
    ({}, ("worker_run_id",), {"intent_id": "s1_0"}),
])
def test_stamp_fills_only_the_owner_keys_the_row_lacks(row_keys, summary_drop, expected):
    row = {**finding_row(1, Verdict.PASS), **row_keys}
    summary = summary_entry(1, [row])
    for key in summary_drop:
        del summary[key]
    payload = build(records_through(9), 10,
                    legacy_payload(10, findings=[row], summaries=[summary]))
    folded = payload["findings"][0]
    assert payload["findings_folded"] == 1
    assert {k: folded[k] for k in ("intent_id", "source_intent_id", "worker_run_id")
            if k in folded} == expected
    assert [k for k in folded if k in FOLD_KEYS] == [k for k in FOLD_KEYS if k in folded]


def test_ambiguous_row_is_neither_folded_nor_stamped():
    row = finding_row(1, Verdict.REVIEW)
    legacy = legacy_payload(10, findings=[row],
                            summaries=[summary_entry(1, [row]), summary_entry(2, [row])])
    payload = build(records_through(9), 10, legacy)
    assert dumps(payload["findings"]) == dumps([row])
    assert "findings_folded" not in payload


def test_conflicting_owner_is_neither_folded_nor_stamped():
    row = {**finding_row(1, Verdict.PASS), "worker_run_id": "w-1-0"}
    summary = summary_entry(1, [row])
    summary["worker_run_id"] = "w-2-0"                                  # contradicts the row
    payload = build(records_through(9), 10,
                    legacy_payload(10, findings=[row], summaries=[summary]))
    assert dumps(payload["findings"]) == dumps([row])
    assert "findings_folded" not in payload


def _late_secret_case():
    """Round-1 attempt `r1_lateq9tok` whose summary names no worker, so the row folds against
    the round-1 record whatever its projection is."""
    base = records_through(9)
    records = (base[0], fx.synthetic_record(1, 1, intent_id="r1_lateq9tok"), *base[1:])
    row = finding_row(1, Verdict.PASS, 3)
    summary = summary_entry(1, [row], intent_id="r1_lateq9tok")
    del summary["worker_run_id"]
    return records, legacy_payload(10, findings=[row], summaries=[summary])


def test_tombstoned_owner_intent_is_never_stamped():
    records, legacy = _late_secret_case()
    control = build(records, 10, legacy)                               # paired allow case
    assert control["findings"][0]["intent_id"] == "r1_lateq9tok"
    host = fx.FakeLineageHost()
    host.add_secret("lateq9tok")                       # the record is re-projected as tombstone
    round_input, *_ = fx.issue(records, for_round=10, host=host)
    tomb = [r for r in round_input.snapshot.records if r.intent_id == "r1_lateq9tok"]
    assert [r.redacted for r in tomb] == [True]
    payload = build(records, 10, legacy, host=host)
    folded = payload["findings"][0]
    assert payload["findings_folded"] == 1 and "rationale" not in folded   # still folds
    assert "intent_id" not in folded and "worker_run_id" not in folded
    assert "lateq9tok" not in dumps(payload)


def test_tombstone_of_the_registered_worker_is_never_stamped():
    """A worker run ID registered as a context ID tombstones its record (W-8): the owner that
    names only its intent must not get that intent stamped."""
    records = records_through(9)
    row = finding_row(1, Verdict.REVIEW)
    summary = summary_entry(1, [row])
    del summary["worker_run_id"]
    legacy = legacy_payload(10, findings=[row], summaries=[summary])
    assert build(records, 10, legacy)["findings"][0]["intent_id"] == "s1_0"   # control
    payload = build(records, 10, legacy, host=fx.FakeLineageHost(context_ids=["w-1-0"]))
    folded = payload["findings"][0]
    assert payload["findings_folded"] == 1
    assert "intent_id" not in folded and "worker_run_id" not in folded


@pytest.mark.parametrize("excluded", ["s1_0", "w-1-0", "both"])
def test_owner_stamp_refuses_an_id_the_exclusion_state_excludes(excluded):
    """The `excluded_identifier` half of the egress rule, isolated: projection already turns
    an excluded record into a tombstone (previous tests), so the end-to-end path cannot reach
    an excluded ID on a live record. The helper is checked directly with a live snapshot and
    an exclusion state that refuses the ID, with a paired allow case."""
    from base_harness.planner.lineage_payload import (
        _owner_stamp,
        _resolve_finding_attribution,
    )

    records = records_through(1)
    row = finding_row(1, Verdict.PASS)
    owner = summary_entry(1, [row])
    attribution = _resolve_finding_attribution(row, owner, records)
    assert attribution is not None and attribution.round_index == 1
    allow = fx.FakeLineageHost().exclusion_state(RUN)
    assert _owner_stamp(attribution, allow, frozenset()) == {
        "intent_id": "s1_0", "worker_run_id": "w-1-0"}
    secrets = ["s1_0", "w-1-0"] if excluded == "both" else [excluded]
    refuse = fx.FakeLineageHost(secrets=secrets).exclusion_state(RUN)
    assert _owner_stamp(attribution, refuse, frozenset()) == {}
    # An excluded ID the row already carries also blocks stamping the other one.
    worker_row = {**row, "worker_run_id": "w-1-0"}
    worker_attribution = _resolve_finding_attribution(worker_row, owner, records)
    assert worker_attribution is not None and worker_attribution.stampable == ("intent_id",)
    worker_only = fx.FakeLineageHost(secrets=["w-1-0"]).exclusion_state(RUN)
    assert _owner_stamp(worker_attribution, worker_only, frozenset()) == {}
    # The tombstone set alone also refuses.
    assert _owner_stamp(attribution, allow, frozenset({"s1_0"})) == {}


def test_compaction_keeps_the_stamped_owner_keys():
    findings, summaries, *_ = _round10_case()
    payload = build(records_through(9), 10,
                    legacy_payload(10, findings=findings, summaries=summaries,
                                   decisions=_decisions(9)))
    stamped = {row["title"]: row for row in payload["findings"]
               if "call_ids" in row and "intent_id" in row}
    assert len(stamped) == 14
    out = compact_planner_payload(payload, target_tokens=6_000, aggressive=True).payload
    survivors = [row for row in out["findings"] if row.get("title") in stamped]
    assert survivors
    for row in survivors:
        want = stamped[row["title"]]
        assert (row["intent_id"], row["worker_run_id"]) == (want["intent_id"],
                                                            want["worker_run_id"])


# =========================================================================== row 4: decisions


def _decisions(count: int, length: int = 500) -> list[dict[str, Any]]:
    return [
        {"round_index": r, "action": "continue", "summary": f"R{r}:" + "d" * length,
         "intent_ids": [f"s{r}_0"], "stop_reason": None}
        for r in range(1, count + 1)
    ]


def test_prior_decisions_keep_the_last_three_summaries_and_cut_older_ones():
    decisions = _decisions(6)
    decisions[1]["summary"] = "short"                                  # <= 300: unchanged
    decisions[2]["summary"] = "e" * 300                                # exactly 300: unchanged
    legacy = legacy_payload(7, decisions=decisions)
    before = copy.deepcopy(legacy)
    payload = build(records_through(6), 7, legacy)
    assert legacy == before
    out = payload["prior_decisions"]
    assert out[0]["summary"] == decisions[0]["summary"][:300] + FOLD_MARK
    assert len(out[0]["summary"]) == 300 + len(FOLD_MARK)
    assert out[1]["summary"] == "short" and out[2]["summary"] == "e" * 300
    assert out[3:] == decisions[3:]                                    # last three full
    for got, want in zip(out, decisions, strict=True):
        assert {k: v for k, v in got.items() if k != "summary"} == {
            k: v for k, v in want.items() if k != "summary"}


@pytest.mark.parametrize(("summary", "kept"), [
    # Astra Iter2 P2: "[masked]" spans the 300th character -> the cut backs up before "[".
    ("a" * 297 + "[masked] tail" + "z" * 50, "a" * 297),
    ("b" * 295 + "[redacted] tail" + "z" * 50, "b" * 295),
    ("c" * 299 + "[omitted]" + "z" * 50, "c" * 299),
    # Controls: a marker that ends at char 299 is whole; a bracket with a space is prose.
    ("d" * 292 + "[masked]" + "z" * 50, "d" * 292 + "[masked]"),
    ("e" * 295 + "[see the note]" + "z" * 50, ("e" * 295 + "[see the note]")[:300]),
    ("f" * 400, "f" * 300),
])
def test_decision_cut_never_splits_a_redaction_marker(summary, kept):
    decisions = _decisions(6)
    decisions[0]["summary"] = summary
    payload = build(records_through(6), 7, legacy_payload(7, decisions=decisions))
    got = payload["prior_decisions"][0]["summary"]
    assert got == kept + FOLD_MARK
    assert summary.startswith(got.removesuffix(FOLD_MARK))
    for marker in ("[masked]", "[redacted]", "[omitted]"):
        for n in range(2, len(marker)):
            assert marker[:n] + FOLD_MARK not in got


def test_three_or_fewer_decisions_are_untouched():
    decisions = _decisions(3)
    payload = build(records_through(3), 4, legacy_payload(4, decisions=decisions))
    assert payload["prior_decisions"] == decisions


def test_folded_prior_decisions_still_drop_a_late_registered_secret_id():
    decisions = _decisions(6)
    decisions[0]["intent_ids"] = ["r1_lateq9tok", "s1_0"]
    base = records_through(6)
    records = (base[0], fx.synthetic_record(1, 1, intent_id="r1_lateq9tok"), *base[1:])
    legacy = legacy_payload(7, decisions=decisions)
    control = build(records, 7, legacy)
    assert control["prior_decisions"][0]["intent_ids"] == ["r1_lateq9tok", "s1_0"]
    host = fx.FakeLineageHost()
    host.add_secret("lateq9tok")                                       # registered late
    payload = build(records, 7, legacy, host=host)
    assert "lateq9tok" not in dumps(payload)
    folded = payload["prior_decisions"][0]
    assert folded["summary"].endswith(FOLD_MARK)
    assert folded["intent_ids"] == ["s1_0"]


# =========================================================================== no ledger cap


def test_intent_ledger_has_no_soft_cap_and_stays_append_only():
    records = tuple(fx.synthetic_record(1 + n // 10, n % 10) for n in range(300))
    planning = records[-1].round_index + 1
    payload = build(records, planning, legacy_payload(planning))
    assert len(payload["intent_ledger"]) == payload["intent_ledger_total"] == 300
    assert [card["id"] for card in payload["intent_ledger"]] == [r.intent_id for r in records]
    shorter = build(records[:290], planning, legacy_payload(planning))
    assert payload["intent_ledger"][:290] == shorter["intent_ledger"]


# =========================================================================== compaction


def test_compaction_keeps_folded_call_ids_and_the_fold_count():
    findings, summaries, *_ = _round10_case()
    payload = build(records_through(9), 10,
                    legacy_payload(10, findings=findings, summaries=summaries,
                                   decisions=_decisions(9)))
    untouched = compact_planner_payload(payload, target_tokens=None)
    assert dumps(untouched.payload) == dumps(payload)
    result = compact_planner_payload(payload, target_tokens=6_000, aggressive=True)
    out = result.payload
    assert out["findings_folded"] == 14                                # never rewritten
    folded_rows = {row["title"]: row for row in payload["findings"] if "call_ids" in row}
    survivors = [row for row in out["findings"] if row.get("title") in folded_rows]
    assert survivors                                                   # some folded rows kept
    for row in survivors:
        assert row["call_ids"] == folded_rows[row["title"]]["call_ids"]
    assert any(row.get("verdict") == "FAIL" for row in out["findings"])


def test_compaction_keeps_provenance_and_assurance_of_a_surviving_folded_row():
    """Astra Iter2 P1: the aggressive compactor must not strip identity, provenance or
    assurance metadata from a folded row it keeps."""
    findings, summaries, *_ = _round10_case()
    target = next(row for row in findings
                  if row["verdict"] == "PASS" and "/api/r1/" in row["target"])
    index = findings.index(target)
    extra = {"evidence_ids": ["e1"], "assurance_tier": "verified", "source_intent_id": "s1_0"}
    findings[index] = {**target, **extra}
    for summary in summaries:                                          # keep ownership exact
        summary["findings"] = [findings[index] if row == target else row
                               for row in summary["findings"]]
    payload = build(records_through(9), 10,
                    legacy_payload(10, findings=findings, summaries=summaries,
                                   decisions=_decisions(9)))
    folded = payload["findings"][index]
    assert "rationale" not in folded
    for key, value in extra.items():
        assert folded[key] == value                                    # the builder keeps them
    out = compact_planner_payload(payload, target_tokens=6_000, aggressive=True).payload
    survivors = [row for row in out["findings"] if row.get("title") == target["title"]]
    assert len(survivors) == 1
    survivor = survivors[0]
    for key, value in extra.items():
        assert survivor[key] == value, key
    assert survivor["call_ids"] == folded["call_ids"]


def test_compact_finding_keeps_every_identity_key_of_a_folded_row():
    from base_harness.context_compaction import _compact_finding

    row = {"vulnerability_id": "v1", "id": "f1", "check": "xss", "verdict": "PASS",
           "title": "t", "target": "u", "reason_code": "X", "assurance_tier": "verified",
           "intent_id": "s1_0", "source_intent_id": "s0_0", "worker_run_id": "w-1-0",
           "call_ids": ["c1"], "evidence_ids": ["e1"]}
    assert _compact_finding(row, recent=False) == row
    legacy_row = finding_row(1, Verdict.PASS)
    compact = _compact_finding(legacy_row, recent=False)
    assert set(compact) == {"check", "verdict", "reason_code", "title", "target", "collection",
                            "evidence"}


def test_compact_finding_keeps_call_ids_of_a_folded_row():
    from base_harness.context_compaction import _compact_finding

    row = {"check": "xss", "verdict": "PASS", "title": "t", "target": "u",
           "reason_code": "X", "call_ids": [f"c{n}" for n in range(12)]}
    compact = _compact_finding(row, recent=False)
    assert compact["call_ids"] == [f"c{n}" for n in range(10)]
    assert compact["evidence_omitted_count"] == 2
    legacy_row = finding_row(1, Verdict.PASS)
    assert "call_ids" not in _compact_finding(legacy_row, recent=False)


# =========================================================================== size and I1


def test_long_run_byte_reduction():
    """A 54-round shape like run e586a0a: ~257 verbose findings and 54 prose decisions."""
    rounds = 54
    summaries, findings = [], []
    for r in range(1, rounds + 1):
        own = [finding_row(r, verdict, n) for n, verdict in enumerate(
            (Verdict.REVIEW, Verdict.PASS, Verdict.REVIEW, Verdict.PASS, Verdict.REVIEW))]
        if r % 9 == 0:
            own.append(finding_row(r, Verdict.FAIL, 9))
        findings.extend(own)
        summaries.append(summary_entry(r, own))
    decisions = _decisions(rounds, length=2_200)
    guidance = {k: GUIDANCE_TEXT[k] for k in HOISTED}
    legacy = legacy_payload(rounds + 1, findings=findings, summaries=summaries,
                            decisions=decisions, guidance=guidance)
    payload = build(records_through(rounds), rounds + 1, legacy)
    unfolded = len(dumps(findings)) + len(dumps(decisions))
    folded = len(dumps(payload["findings"])) + len(dumps(payload["prior_decisions"]))
    assert len(findings) >= 257
    assert payload["findings_folded"] == 5 * (rounds - 2)              # R1-R52 PASS/REVIEW
    assert folded < unfolded * 0.25, (unfolded, folded)


@pytest.mark.parametrize("name", sorted(fx.LEGACY_CASES))
def test_legacy_payload_bytes_are_unchanged(name):
    """I1: the legacy builders still produce the recorded Wave 1 legacy fixture bytes."""
    assert fx.build_legacy(name) == fx.load_legacy(name)
