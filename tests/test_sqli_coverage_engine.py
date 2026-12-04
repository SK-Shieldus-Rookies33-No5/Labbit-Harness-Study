"""SQLi coverage through the real engine and settlement store.

Contracts (design 4.2, 6.3, 7.2, 12.1, 12.3 T-G5/T-G7, 12.4 T-P1, 12.5 T-B1): a run that declares
`coverage_checks.sqli` settles on the ledger the engine computes from the worker archives; open
units and the single unbound-origin gap keep it incomplete and cannot be corrected to complete;
undeclared and BOLA-only runs settle to the bytes they always did. Offline: a scripted planner and
workers replaying prebuilt archives; no model, network or target.
"""

import csv
import io
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from support.bola_coverage_bank import ScriptedPlanner, decisions, task
from test_coverage_ledger_settlement import _head_json, _publish_complete
from test_sqli_coverage_ledger import (
    ALL_UNITS,
    CATEGORY,
    DETAIL,
    LANG,
    ORIGIN,
    OTHER_ORIGIN,
    PLACEHOLDER,
    Q,
    ReviewWorker,
    Worker,
    declared,
    worker_set,
)

from base_harness.app import _write_engine_reports
from base_harness.coverage import SQLI_ARTIFACT
from base_harness.engine import ExplorationEngine, RunManager
from base_harness.run_db import NAME
from base_harness.settlement import COVERAGE_COLUMNS, SettlementStore, digest
from base_harness.types import (
    BolaApiCandidate,
)
from base_harness.worker_profiles import load_snapshot


class ReplayWorker:
    def __init__(self, artifacts):
        self.artifacts = artifacts

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        return self.artifacts[intent.id]


def run_engine(tmp_path, workers, spec=None, *, run_id="job", snapshot=None):
    """`snapshot` defaults to every profile on disk, as the production planner exposes."""
    artifacts = {w.intent_id: w.artifact() for w in workers}
    plan = decisions(*(task(w.intent_id) for w in workers), completions=2)
    manager = RunManager(
        ExplorationEngine(
            ScriptedPlanner(plan, snapshot or load_snapshot()), ReplayWorker(artifacts),
        ),
        out_dir=tmp_path / "out",
        on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        result = manager.run(spec or declared(), run_id=run_id)
    finally:
        manager.shutdown()
    store = SettlementStore(tmp_path / "out" / run_id / NAME)
    return result, store.read(run_id), store


def receipt_rows(store, run_id="job"):
    with closing(sqlite3.connect(store.path)) as db:
        data = bytes(
            db.execute(
                "SELECT data FROM receipts WHERE run=? AND artifact=?", (run_id, SQLI_ARTIFACT)
            ).fetchone()[0]
        ).decode()
    reader = list(csv.reader(io.StringIO(data)))
    assert tuple(reader[0]) == COVERAGE_COLUMNS
    return reader[1:]


def assert_ledger_agrees(decision, store):
    """T-G5: receipt rows, counts and the unfinished list are three views of one ledger."""
    rows = receipt_rows(store)
    counts = decision["coverage"]["sqli"]
    by_state = {}
    for row in rows:
        by_state[row[1]] = by_state.get(row[1], 0) + 1
    assert counts["pass"] == by_state.get("pass", 0)
    assert counts["fail"] == by_state.get("fail", 0)
    assert counts["unassessed"] == by_state.get("unassessed", 0)
    assert counts["out_of_scope"] == by_state.get("out_of_scope", 0)
    assert counts["gaps"] == by_state.get("gap", 0)
    assert counts["review_verifier"] == 0 and "review" not in by_state
    open_ids = {row[0] for row in rows if row[1] in ("unassessed", "gap")}
    assert {item for item in decision.get("unfinished", ()) if item.startswith("sqli:")} == {
        "sqli:" + unit for unit in open_ids
    }
    return rows


def assert_cannot_complete(store, decision, run_id="job"):
    with pytest.raises(ValueError, match="unfinished mandatory work|unverified coverage"):
        store.correct(run_id, decision["id"], reason="promote", assessment="complete")
    head = _head_json(store.path)
    with pytest.raises(ValueError, match="unfinished mandatory work|unverified coverage"):
        _publish_complete(store.path, decision["id"])
    assert _head_json(store.path) == head


# --- T-G5 / A1: clean, vulnerable, no work, partial ------------------------------------------


def test_clean_target_with_every_unit_passed_is_achieved(tmp_path):
    result, decision, store = run_engine(tmp_path, worker_set())
    assert (decision["assessment"], decision["objective_outcome"]) == ("complete", "achieved")
    assert not decision.get("unfinished")
    rows = assert_ledger_agrees(decision, store)
    assert sorted(row[1] for row in rows) == ["out_of_scope", "pass", "pass", "pass"]
    assert {row[0] for row in rows if row[1] == "pass"} == ALL_UNITS
    assert PLACEHOLDER in {row[0] for row in rows}
    assert decision["coverage"]["sqli"]["pass"] == 3
    assert decision["validations"]["coverage_sqli"] == "valid"
    expected = (
        ",".join(COVERAGE_COLUMNS) + "\r\n" + "".join(",".join(row) + "\r\n" for row in rows)
    ).encode()
    assert decision["selected"][SQLI_ARTIFACT] == digest(expected)


def test_a_vulnerable_unit_still_closes_the_ledger(tmp_path):
    _, decision, store = run_engine(tmp_path, worker_set(verdicts=("FAIL", "PASS", "PASS")))
    assert decision["objective_outcome"] == "achieved"
    rows = assert_ledger_agrees(decision, store)
    assert decision["coverage"]["sqli"]["fail"] == 1
    assert [row[1] for row in rows if row[0] == CATEGORY] == ["fail"]


def test_declared_work_that_nobody_did_is_a_row_per_unit_and_never_complete(tmp_path):
    _, decision, store = run_engine(tmp_path, [Worker("idle")])
    # The idle worker is itself a clean chain for category; nothing else was done.
    rows = assert_ledger_agrees(decision, store)
    assert (decision["assessment"], decision["reason"]) == ("incomplete", "coverage_unfinished")
    assert set(decision["unfinished"]) == {"sqli:" + Q, "sqli:" + LANG}
    assert {row[0] for row in rows} == {CATEGORY, Q, LANG, PLACEHOLDER}
    assert_cannot_complete(store, decision)


def test_a_run_with_no_worker_at_all_has_every_declared_unit_as_not_attempted(tmp_path):
    _, decision, store = run_engine(tmp_path, [])
    rows = assert_ledger_agrees(decision, store)
    assert len(rows) == 4
    assert {row[2] for row in rows if row[1] == "unassessed"} == {"not_attempted"}
    assert decision["coverage"]["sqli"]["details"] == [["unassessed_not_attempted", 3]]
    assert decision["unfinished"] == sorted("sqli:" + unit for unit in ALL_UNITS)
    assert (decision["assessment"], decision["objective_outcome"]) == ("incomplete", "incomplete")
    assert_cannot_complete(store, decision)


@pytest.mark.parametrize("how", ["403", "429", "truncated", "timeout", "header_change", "budget"])
def test_a3_an_interrupted_observation_leaves_the_unit_open(tmp_path, how):
    w = Worker("cut")
    if how == "403":
        w.set_status(4, 403)
    elif how == "429":
        w.set_status(4, 429)
    elif how == "truncated":
        w.txs[w.ids[4]]["response"]["body"]["truncated"] = True
    elif how == "timeout":
        w.txs[w.ids[4]]["execution"]["timeout"] = True
    elif how == "header_change":
        w.record_changes["chain_exact"] = False
    else:  # budget exhausted after eight requests: no verifier record at all
        w.has_record, w.verified, w.findings = False, [], []
        w.ids, w.activities = w.ids[:8], w.activities[:8]
    rest = [Worker("wq", param="q"), Worker("wl", param="lang", path=DETAIL)]
    _, decision, store = run_engine(tmp_path, [w, *rest])
    assert_ledger_agrees(decision, store)
    assert (decision["assessment"], decision["reason"]) == ("incomplete", "coverage_unfinished")
    assert decision["unfinished"] == ["sqli:" + CATEGORY]
    assert_cannot_complete(store, decision)


def test_a4_a_value_the_archive_masks_cannot_close_its_unit(tmp_path):
    w = Worker("masked", value="[masked]")
    _, decision, store = run_engine(tmp_path, [w, *worker_set()[1:]])
    rows = assert_ledger_agrees(decision, store)
    assert [row[2] for row in rows if row[0] == CATEGORY] == ["evidence_unqualified"]
    assert decision["assessment"] == "incomplete"


def test_a5_an_archive_that_lost_a_transaction_opens_the_unit_in_the_engine(tmp_path):
    w, *rest = worker_set()
    artifact_only = Worker("wc")
    del artifact_only.txs[artifact_only.ids[3]]
    _, decision, store = run_engine(tmp_path, [artifact_only, *rest])
    assert decision["unfinished"] == ["sqli:" + CATEGORY]
    assert_ledger_agrees(decision, store)


def test_s7_through_the_engine_only_an_attributed_review_changes_the_outcome(tmp_path):
    base = worker_set()
    _, kept, _ = run_engine(
        tmp_path / "a", [*base, ReviewWorker(reason="NOT_OBSERVABLE", attest=False)]
    )
    assert (kept["assessment"], kept["objective_outcome"]) == ("complete", "achieved")
    assert dict(map(tuple, kept["coverage"]["sqli"]["details"]))["path_review_unattributed"] == 1
    for name, reason in (("b", "CONFLICTING"), ("c", "SUSPECTED_UNCONFIRMED")):
        _, reopened, store = run_engine(tmp_path / name, [*base, ReviewWorker(reason=reason)])
        assert reopened["assessment"] == "incomplete"
        assert reopened["unfinished"] == ["sqli:" + CATEGORY]
        assert [row[2] for row in receipt_rows(store) if row[0] == CATEGORY] == [
            "contradicting_review"
        ]
    # Astra rev-3: a stale summary parameter cannot reopen the wrong unit.
    stale = ReviewWorker(reason="CONFLICTING")
    stale.review_records = [replace(stale.review_records[0], parameter="q")]
    _, survived, _ = run_engine(tmp_path / "d", [*base, stale])
    assert (survived["assessment"], survived["objective_outcome"]) == ("complete", "achieved")
    assert (
        dict(map(tuple, survived["coverage"]["sqli"]["details"]))["path_review_unattributed"] == 1
    )


def test_undeclared_query_names_are_reported_without_changing_the_outcome(tmp_path):
    _, decision, _ = run_engine(tmp_path, worker_set())
    details = dict(map(tuple, decision["coverage"]["sqli"]["details"]))
    assert details["observed_undeclared_query_names"] == 2  # limit on /api/items and on the detail
    assert decision["objective_outcome"] == "achieved"


# --- T-G7 through the engine: an unbound origin ------------------------------------------------


@pytest.mark.parametrize("targets", [(), (ORIGIN + "/", OTHER_ORIGIN + "/")])
def test_g7_unbound_origin_is_one_gap_row_and_never_complete(tmp_path, targets):
    spec = declared(targets=targets)
    result, decision, store = run_engine(tmp_path, worker_set(), spec)
    with closing(sqlite3.connect(store.path)) as db:
        data = bytes(
            db.execute(
                "SELECT data FROM receipts WHERE run='job' AND artifact=?", (SQLI_ARTIFACT,)
            ).fetchone()[0]
        ).decode()
    assert (
        data == ",".join(COVERAGE_COLUMNS) + "\r\ngap_sqli_origin_unbound,gap,origin_unbound,,\r\n"
    )
    counts = decision["coverage"]["sqli"]
    assert (
        counts["pass"],
        counts["fail"],
        counts["review_verifier"],
        counts["unassessed"],
        counts["out_of_scope"],
        counts["gaps"],
    ) == (0, 0, 0, 0, 0, 1)
    assert counts["details"] == [["declared_units_unmaterialized", 3], ["gap_origin_unbound", 1]]
    assert decision["unfinished"] == ["sqli:gap_sqli_origin_unbound"]
    assert (decision["assessment"], decision["reason"]) == ("incomplete", "coverage_unfinished")
    assert_cannot_complete(store, decision)


def test_g7_the_bound_control_has_no_gap_row(tmp_path):
    _, decision, store = run_engine(tmp_path, worker_set())
    assert not [row for row in receipt_rows(store) if row[1] == "gap"]
    assert len([row for row in receipt_rows(store) if row[1] != "out_of_scope"]) == 3


# --- T-P1 legacy BOLA unfinished is kept for a SQLi-only run ----------------------------------


def test_p1_legacy_bola_unfinished_work_still_blocks_a_sqli_only_run(tmp_path):
    lead = BolaApiCandidate(
        "lead-1",
        "GET",
        ORIGIN + "/api/accounts/{object}",
        "javascript",
        "wc",
        "wc-run",
        "c",
        "t",
    )
    w = worker_set()
    summary_with_lead = replace(w[0].summary(), discovered_bola_candidates=(lead,))

    class LeadWorker(Worker):
        def summary(self):
            return summary_with_lead

    leader = LeadWorker("wc")
    spec = declared(metadata={"planner_guidance": "bola"})
    # The legacy BOLA gate needs a known snapshot that can dispatch bola_idor.
    _, decision, store = run_engine(tmp_path, [leader, *w[1:]], spec, snapshot=load_snapshot())
    assert decision["assessment"] == "incomplete"
    assert "lead-1" in decision["unfinished"]
    # The SQLi side is closed and agrees with its receipt.
    assert decision["coverage"]["sqli"]["pass"] == 3
    assert not [item for item in decision["unfinished"] if item.startswith("sqli:")]
