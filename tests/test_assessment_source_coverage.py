"""Offline assessment importer for coverage runs (design 8.1-8.3, tests 12.5 R1-R10b).

Archives are built through the real settlement path (SettlementStore.settle, RunDB.publish_summary,
SettlementStore.correct) with coverage_bola / coverage_sqli rules and hand-written ledger receipts,
then closed and copied before reading. Offline only.
"""

import csv
import io
import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from test_assessment_initialization import _approved_input, _initialize, _rows
from test_assessment_source import _assert_invalid, _read
from test_contracts import DC01, contract_store, respond, run_rows
from test_contracts import RUN as CONTRACT_RUN
from test_contracts import catalog as contract_catalog
from test_contracts import settle as contract_settle
from test_run_db_cli import snapshot as directory_snapshot

from base_harness.contracts import parse_catalog
from base_harness.report.assessment_source import AssessmentSourceError, read_assessment_source
from base_harness.run_db import RunDB
from base_harness.settlement import (
    COVERAGE_COLUMNS,
    FILE_DOWNLOAD_VERIFICATION_ARTIFACT,
    FILE_DOWNLOAD_VERIFICATION_COLUMNS,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    coverage_scope_attempt,
    digest,
)
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
)

RUN = "cov-run"
ATTEMPT = coverage_scope_attempt('{"bola":{"methods":["GET"]},"sqli":{}}')
OTHER_ATTEMPT = coverage_scope_attempt("another scope")
U1, U2, U3 = "sqli_0123456789abcdef", "sqli_fedcba9876543210", "sqli_1111111111111111"
PASS = "sqli_aaaaaaaaaaaaaaaa"
# A second open query unit: a bound SQLi ledger never also holds the unbound-origin gap.
U4 = "sqli_4444444444444444"
B1, BPASS = "bola_0123456789abcdef", "bola_bbbbbbbbbbbbbbbb"
GAP = "gap_sqli_origin_unbound"
BGAP = "gap_discovery_not_run"
MARKER = "coverage:coverage_sqli:unverified"
BOLA_MARKER = "coverage:coverage_bola:unverified"


def rule(artifact, **changes):
    fields = dict(
        artifact=artifact, kind="csv", required=True, allow_empty=True,
        columns=COVERAGE_COLUMNS, attempts=(ATTEMPT,), producer="coverage_ledger",
    )
    return Rule(**(fields | changes))


SQLI, BOLA = rule("coverage_sqli"), rule("coverage_bola")
DOWNLOAD = Rule(
    FILE_DOWNLOAD_VERIFICATION_ARTIFACT, "csv", columns=FILE_DOWNLOAD_VERIFICATION_COLUMNS,
    producer="file_download_verifier",
)


def ledger(*rows):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(COVERAGE_COLUMNS)
    writer.writerows(rows)
    return out.getvalue().encode()


def open_unit(unit):
    return (unit, "unassessed", "not_attempted", "", "")


def gap(name):
    return (name, "gap", "origin_unbound", "", "")


def closed_unit(unit):
    return (unit, "pass", "", "worker-1", "call-1")


SQLI_OPEN = ledger(closed_unit(PASS), open_unit(U1), open_unit(U4))
SQLI_OPEN_2 = ledger(open_unit(U2))
SQLI_CLOSED = ledger(closed_unit(PASS))
SQLI_CLOSED_2 = ledger(closed_unit(PASS), closed_unit("sqli_cccccccccccccccc"))
BOLA_OPEN = ledger(closed_unit(BPASS), open_unit(B1), gap(BGAP))
BOLA_CLOSED = ledger(closed_unit(BPASS))


class Built:
    def __init__(self, store, saved, root):
        self.store, self.saved, self.root = store, saved, root
        self.original = store.path

    def copy(self, tmp_path, name="copy"):
        """Close the run and copy it to another directory before reading it."""
        with closing(sqlite3.connect(self.original)) as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        folder = tmp_path / "copies" / name
        folder.mkdir(parents=True)
        path = folder / "source.db"
        shutil.copyfile(self.original, path)
        return path


def build(
    tmp_path, receipts, rules=(SQLI,), *, status="completed", stop="planner_completed",
    late=(), publish=True, full=True, **settle,
):
    """Settle with the given (artifact, data, attempt) receipts, then publish the summary."""
    root = tmp_path / "original"
    root.mkdir(parents=True, exist_ok=True)
    path = root / "run.sqlite3"
    RunDB(path).initialize(RUN)
    store = SettlementStore(path)
    store.start(RUN, Criteria(tuple(rules)))
    for artifact, data, attempt in receipts:
        store.receive(
            RUN, artifact, origin=RUN, attempt=attempt, sha256=digest(data), completed=True,
            data=data,
        )
    saved = store.settle(RUN, status, stop, **settle)
    for artifact, data, attempt in late:
        store.receive(
            RUN, artifact, origin=RUN, attempt=attempt, sha256=digest(data), completed=True,
            data=data,
        )
    if publish:
        RunDB(path).publish_summary(EngineRunResult(
            RUN, ObjectiveSpec(
                "Assess coverage",
                required_work={} if status == "completed" else {"review": ("intent-a",)},
            ),
            RunLifecycleStatus(status), EngineStopReason(stop), ExplorationState(run_id=RUN),
            settlement=saved,
        ))
        if full:
            fullreport(path)
    return Built(store, saved, root)


def sqli(data, attempt=ATTEMPT):
    return ("coverage_sqli", data, attempt)


def bola(data, attempt=ATTEMPT):
    return ("coverage_bola", data, attempt)


def items(*units, check="sqli"):
    return [f"{check}:{unit}" for unit in units]


def fullreport(path, records=(), run=RUN):
    """Turn the abbreviated terminal receipt into a full report that lists incomplete work."""
    with closing(sqlite3.connect(path)) as db, db:
        raw, meta = db.execute("SELECT json,meta FROM public_reports WHERE revision=0").fetchone()
        doc, meta = json.loads(raw), json.loads(meta)
        doc["state"] = {"run_id": run, "summaries": [], "incomplete_work": list(records)}
        doc["worker_summaries"] = {}
        meta.pop("note", None)
        db.execute(
            "UPDATE public_reports SET json=?,meta=? WHERE revision=0",
            (canonical(doc).encode(), json.dumps(meta)),
        )


def rewrite(path, decision_id, change):
    """Apply `change(body)` to the stored decision and to every report embedding it."""
    with closing(sqlite3.connect(path)) as db, db:
        (text,) = db.execute("SELECT body FROM decisions WHERE id=?", (decision_id,)).fetchone()
        body = json.loads(text)
        change(body)
        db.execute("UPDATE decisions SET body=? WHERE id=?", (canonical(body), decision_id))
        for revision, raw in db.execute("SELECT revision,json FROM public_reports").fetchall():
            doc = json.loads(raw)
            if (doc.get("settlement") or {}).get("id") != decision_id:
                continue
            doc["settlement"] = body
            doc["objective_outcome"] = body["objective_outcome"]
            doc["status"] = body["status"]
            doc["stop_reason"] = body["stop_reason"]
            db.execute(
                "UPDATE public_reports SET json=? WHERE revision=?",
                (canonical(doc).encode(), revision),
            )
    return body


def set_items(*, coverage=None, required=None, download=None, reason=None):
    """A change that rewrites the unfinished lists consistently (sorted, unique)."""

    def change(body):
        if coverage is not None:
            body["coverage_unfinished"] = sorted(set(coverage))
        if download is not None:
            body["file_download_unfinished"] = sorted(set(download))
        if required is not None:
            body["unfinished"] = sorted(set(required))
        else:
            body["unfinished"] = sorted(
                set(body["coverage_unfinished"]) | set(body["file_download_unfinished"])
                | set(body.get("required", []))
            )
        if reason is not None:
            body["reason"] = reason

    return change


def decision_row(path, decision_id):
    with closing(sqlite3.connect(path)) as db:
        return db.execute("SELECT * FROM decisions WHERE id=?", (decision_id,)).fetchone()


def open_ids(path):
    return RunDB(path)


# --- R1-R6: ordinary coverage runs --------------------------------------------------------------


def test_r1_sqli_run_with_open_units_reads_ids_and_withholds_nothing(tmp_path):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    path = built.copy(tmp_path)
    before = directory_snapshot(path.parent)
    source = _read(path, RUN, 0)
    assert source.coverage_unfinished == tuple(sorted(items(U1, U4)))
    assert source.unfinished == () and source.required_work_ids == ()
    assert source.file_download_unfinished == () == source.coverage_identities_unverified
    assert (source.status, source.objective_outcome) == ("completed", "incomplete")
    assert built.saved["reason"] == "coverage_unfinished"
    assert directory_snapshot(path.parent) == before


def test_r1_unbound_origin_gap_is_accepted_and_foreign_gap_names_are_not(tmp_path):
    # T-G7 item 4: the unbound-origin gap is an open row of the receipt; another name is not.
    built = build(tmp_path, [sqli(ledger(gap(GAP)))], coverage_unfinished=items(GAP))
    assert _read(built.copy(tmp_path), RUN, 0).coverage_unfinished == ("sqli:" + GAP,)
    forged = built.copy(tmp_path, "forged")
    rewrite(forged, built.saved["id"], set_items(coverage=items("gap_sqli_other")))
    _assert_invalid(forged, RUN, 0)


def test_r2_missing_ledger_receipt_reads_the_generic_marker(tmp_path):
    built = build(tmp_path, [])
    assert built.saved["coverage_unfinished"] == [MARKER]
    source = _read(built.copy(tmp_path), RUN, 0)
    assert source.coverage_unfinished == (MARKER,)
    assert source.coverage_identities_unverified == () and source.unfinished == ()


def test_r3_mixed_bola_and_sqli_read_both_prefixes(tmp_path):
    built = build(
        tmp_path, [bola(BOLA_OPEN), sqli(SQLI_OPEN)], (BOLA, SQLI),
        coverage_unfinished=[*items(B1, BGAP, check="bola"), *items(U1, U4)],
    )
    source = _read(built.copy(tmp_path), RUN, 0)
    assert source.coverage_unfinished == tuple(sorted(
        [*items(B1, BGAP, check="bola"), *items(U1, U4)]
    ))


def test_r4_bola_only_declared_run_reads_unfinished_coverage(tmp_path):
    # An existing-shape run: only the bola ledger is declared. Its decision lists `bola:` items
    # outside required_work, which the reader refused before it learned the coverage branches.
    built = build(
        tmp_path, [bola(BOLA_OPEN)], (BOLA,), coverage_unfinished=items(B1, BGAP, check="bola"),
    )
    source = _read(built.copy(tmp_path), RUN, 0)
    assert source.coverage_unfinished == tuple(sorted(items(B1, BGAP, check="bola")))
    assert source.unfinished == ()


def test_r4_pre_change_reader_shape_refuses_the_same_archive(tmp_path, monkeypatch):
    # The pre-change rule: every unfinished key must be a declared required_work key.
    from base_harness.report import assessment_source as module

    built = build(
        tmp_path, [bola(BOLA_OPEN)], (BOLA,), coverage_unfinished=items(B1, BGAP, check="bola"),
    )
    path = built.copy(tmp_path)
    monkeypatch.setattr(
        module, "_coverage",
        lambda db, run, decision, criteria, ledger, records: (
            decision["unfinished"], (), (), (),
        ),
    )
    _assert_invalid(path, RUN, 0)


def test_r6_required_work_and_coverage_branches_are_read_separately(tmp_path):
    built = build(
        tmp_path, [sqli(SQLI_OPEN)], status="failed", stop="planner_error",
        unfinished=["review"], coverage_unfinished=items(U1, U4),
    )
    assert built.saved["reason"] == "required_work_unfinished"
    source = _read(built.copy(tmp_path), RUN, 0)
    assert source.unfinished == ("review",)
    assert source.coverage_unfinished == tuple(sorted(items(U1, U4)))
    # Required work is not coverage: a key outside the declarations is refused.
    other = built.copy(tmp_path, "other")
    rewrite(other, built.saved["id"], set_items(coverage=items(U1, U4), required=["undeclared"]))
    _assert_invalid(other, RUN, 0)


def test_r6_file_download_branch_needs_a_rule_and_a_non_required_record(tmp_path):
    built = build(
        tmp_path, [sqli(SQLI_OPEN)], (SQLI, DOWNLOAD), status="failed", stop="planner_error",
        coverage_unfinished=items(U1, U4), file_download_unfinished=["fd-intent"], full=False,
    )
    assert built.saved["file_download_unfinished"] == ["fd-intent"]
    good = built.copy(tmp_path, "good")
    fullreport(good, [{"intent_id": "fd-intent", "reason": "download_incomplete"}])
    source = _read(good, RUN, 0)
    assert source.file_download_unfinished == ("fd-intent",)
    assert source.coverage_unfinished == tuple(sorted(items(U1, U4)))
    for name, records in (
        ("required", [{"intent_id": "fd-intent", "reason": "required_work_unfinished"}]),
        ("other", [{"intent_id": "someone-else", "reason": "download_incomplete"}]),
        ("none", []),
    ):
        bad = built.copy(tmp_path, name)
        fullreport(bad, records)
        _assert_invalid(bad, RUN, 0)
    # Without the receipt-backed record in an abbreviated report there is no backing at all.
    _assert_invalid(built.copy(tmp_path, "abbreviated"), RUN, 0)


def test_file_download_items_are_refused_when_the_rule_is_not_declared(tmp_path):
    built = build(
        tmp_path, [sqli(SQLI_OPEN)], status="failed", stop="planner_error",
        coverage_unfinished=items(U1, U4),
    )
    path = built.copy(tmp_path)
    fullreport(path, [{"intent_id": "fd-intent", "reason": "download_incomplete"}])
    rewrite(path, built.saved["id"], set_items(coverage=items(U1, U4), download=["fd-intent"]))
    _assert_invalid(path, RUN, 0)


LEGACY = "bola-candidate-cap:worker"


def test_legacy_bola_item_needs_a_record_and_an_undeclared_bola_check(tmp_path):
    built = build(
        tmp_path, [sqli(SQLI_OPEN)], status="failed", stop="planner_error",
        coverage_unfinished=[*items(U1, U4), LEGACY],
    )
    good = built.copy(tmp_path, "good")
    fullreport(good, [{"intent_id": LEGACY, "reason": "bola_candidate_limit"}])
    assert LEGACY in _read(good, RUN, 0).coverage_unfinished
    for name, records in (
        ("reason", [{"intent_id": LEGACY, "reason": "required_work_unfinished"}]),
        ("intent", [{"intent_id": "other", "reason": "bola_candidate_limit"}]),
    ):
        bad = built.copy(tmp_path, name)
        fullreport(bad, records)
        _assert_invalid(bad, RUN, 0)
    # With the bola ledger declared the legacy branch does not exist.
    declared = build(
        tmp_path / "declared", [bola(BOLA_CLOSED), sqli(SQLI_OPEN)], (BOLA, SQLI),
        status="failed", stop="planner_error", coverage_unfinished=[*items(U1, U4), LEGACY],
    )
    path = declared.copy(tmp_path, "declared-copy")
    fullreport(path, [{"intent_id": LEGACY, "reason": "bola_candidate_limit"}])
    _assert_invalid(path, RUN, 0)


# --- R7: refusals -------------------------------------------------------------------------------


def _forge(tmp_path, built, **change):
    path = built.copy(tmp_path, "forged")
    rewrite(path, built.saved["id"], set_items(**change))
    return path


@pytest.mark.parametrize("coverage", [
    ["anything"],
    ["xss:xss_0123456789abcdef"],
    ["sqli:abc"],
    ["bare-intent-id"],
    [MARKER, "sqli:" + U1],
    [BOLA_MARKER],
    ["coverage:coverage_xss:unverified"],
    [],
], ids=["arbitrary", "undeclared-check", "bad-shape", "no-record", "a-and-b",
        "undeclared-marker", "other-marker", "unverified-without-items"])
def test_r7_unbacked_or_misshapen_items_are_refused(tmp_path, coverage):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    _assert_invalid(_forge(tmp_path, built, coverage=coverage), RUN, 0)


def test_r7_closed_receipt_with_a_unit_or_marker_item_is_refused(tmp_path):
    closed = build(tmp_path, [sqli(SQLI_CLOSED)])
    assert closed.saved["assessment"] == "complete" and "unfinished" not in closed.saved
    assert _read(closed.copy(tmp_path), RUN, 0).coverage_unfinished == ()
    # A ledger that is closed cannot also leave an item open (nor sit unverified).
    for name, extra in (("unit", "sqli:" + U1), ("marker", MARKER)):
        forced = build(tmp_path / name, [sqli(SQLI_CLOSED)], coverage_unfinished=[extra])
        _assert_invalid(forced.copy(tmp_path, name), RUN, 0)


def test_r7_coverage_keys_without_a_ledger_rule_and_hash_mismatch_are_refused(tmp_path):
    table = Rule("table", "csv", columns=("name",))
    built = build(tmp_path, [], (table,), status="failed", stop="planner_error")
    assert "coverage_unfinished" not in built.saved
    assert _read(built.copy(tmp_path), RUN, 0).coverage_unfinished == ()
    for name, key in (("cu", "coverage_unfinished"), ("fu", "file_download_unfinished")):
        path = built.copy(tmp_path, name)
        rewrite(path, built.saved["id"], lambda body, key=key: body.update({key: []}))
        _assert_invalid(path, RUN, 0)
    covered = build(tmp_path / "c", [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    path = covered.copy(tmp_path, "hash")
    rewrite(path, covered.saved["id"], lambda body: body.update(criteria_hash="0" * 64))
    _assert_invalid(path, RUN, 0)
    other = covered.copy(tmp_path, "stored-hash")
    with closing(sqlite3.connect(other)) as db, db:
        db.execute("UPDATE runs SET criteria_hash=?", ("0" * 64,))
    _assert_invalid(other, RUN, 0)


def test_r7_unsorted_or_duplicated_lists_are_refused(tmp_path):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    for lists in (items(U4, U1)[::1], [*items(U1, U4), "sqli:" + U1]):
        path = built.copy(tmp_path, f"l{len(lists)}")
        rewrite(path, built.saved["id"], lambda body, lists=lists: body.update(
            coverage_unfinished=lists, unfinished=sorted(set(lists)),
        ))
        if lists == sorted(set(lists)):
            assert _read(path, RUN, 0)
        else:
            _assert_invalid(path, RUN, 0)


# --- R7a: row membership -----------------------------------------------------------------------


def _mixed(tmp_path, **kwargs):
    return build(
        tmp_path, [bola(BOLA_OPEN), sqli(SQLI_OPEN)], (BOLA, SQLI),
        coverage_unfinished=[*items(B1, BGAP, check="bola"), *items(U1, U4)], **kwargs,
    )


def _mixed_items(*, sqli_items, bola_items=None):
    return [*(items(B1, BGAP, check="bola") if bola_items is None else bola_items), *sqli_items]


R7A = {
    "i-same-shape": _mixed_items(sqli_items=items(U3, U4)),
    "ii-closed-id": _mixed_items(sqli_items=items(PASS, U4)),
    "iii-gap-swap": _mixed_items(sqli_items=items(U1, BGAP)),
    "iii-gap-swap-back": _mixed_items(
        sqli_items=items(U1, U4), bola_items=items(B1, GAP, check="bola"),
    ),
    "iv-missing": _mixed_items(sqli_items=items(U1)),
    "v-extra": _mixed_items(sqli_items=items(U1, U4, U3)),
    "bola-missing": _mixed_items(sqli_items=items(U1, U4), bola_items=items(B1, check="bola")),
}


def test_r7a_control_reads_and_every_membership_forgery_is_refused(tmp_path):
    built = _mixed(tmp_path)
    assert _read(built.copy(tmp_path, "control"), RUN, 0).coverage_unfinished
    for name, forged in R7A.items():
        path = built.copy(tmp_path, name)
        rewrite(path, built.saved["id"], set_items(coverage=forged))
        _assert_invalid(path, RUN, 0)


def test_r7a_ids_from_another_scope_or_after_the_cutoff_are_refused(tmp_path):
    foreign = ledger(open_unit(U3))
    # (vi) a receipt of another scope attempt, (vii) a receipt that arrived after the cutoff.
    built = build(
        tmp_path, [sqli(SQLI_OPEN), sqli(foreign, OTHER_ATTEMPT)],
        coverage_unfinished=items(U1, U4),
        late=[sqli(foreign)],
    )
    history = built.store.receipt_history(RUN)
    assert [row["attempt"] for row in history] == [ATTEMPT, OTHER_ATTEMPT, ATTEMPT]
    assert [row["disposition"] for row in history][-1] == "late_receipt"
    assert _read(built.copy(tmp_path, "control"), RUN, 0).coverage_unfinished
    for seq in (2, 3):
        path = built.copy(tmp_path, f"seq{seq}")
        with closing(sqlite3.connect(path)) as db, db:
            # The archive keeps no bytes for these rows; restore them so only membership fails.
            db.execute("UPDATE receipts SET data=?,claimed=? WHERE seq=?", (
                foreign, digest(foreign), seq,
            ))
        rewrite(path, built.saved["id"], set_items(coverage=items(U3)))
        _assert_invalid(path, RUN, 0)


# --- R7b: receipt bytes unavailable ------------------------------------------------------------


def _damage(path, how):
    with closing(sqlite3.connect(path)) as db, db:
        if how == "empty":
            db.execute("UPDATE receipts SET data=x'' WHERE artifact='coverage_sqli'")
        elif how == "flip":
            (data,) = db.execute(
                "SELECT data FROM receipts WHERE artifact='coverage_sqli'"
            ).fetchone()
            db.execute(
                "UPDATE receipts SET data=? WHERE artifact='coverage_sqli'",
                (bytes([data[0] ^ 1]) + data[1:],),
            )
        elif how == "text":
            db.execute("UPDATE receipts SET data=CAST(data AS TEXT) WHERE artifact='coverage_sqli'")
        elif how == "delete":
            db.execute("DELETE FROM receipts WHERE artifact='coverage_sqli'")
        elif how == "attempt":
            db.execute("UPDATE receipts SET attempt='scope:'||substr(attempt,7,63)||'0'")
        elif how == "claimed":
            db.execute("UPDATE receipts SET claimed=? WHERE artifact='coverage_sqli'", ("0" * 64,))


@pytest.mark.parametrize("how", ["attempt", "claimed"])
def test_stored_metadata_contradicting_the_decision_entry_is_refused(tmp_path, how):
    # Astra impl review P1 (D-7): missing or altered bytes make a receipt unprovable (R7b);
    # a stored row whose attempt or claimed digest contradicts the decision's own entry makes
    # the archive inconsistent, open or closed, initial or historical revision.
    for name, data, kwargs in (
        ("open", SQLI_OPEN, {"coverage_unfinished": items(U1, U4)}),
        ("closed", SQLI_CLOSED, {}),
    ):
        built = build(tmp_path / name, [sqli(data)], **kwargs)
        path = built.copy(tmp_path / name)
        _damage(path, how)
        _assert_invalid(path, RUN, 0)


@pytest.mark.parametrize("how", ["empty", "flip", "text", "delete"])
def test_r7b_unprovable_receipt_downgrades_ids_to_the_generic_marker(tmp_path, how):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    path = built.copy(tmp_path)
    _damage(path, how)
    source = _read(path, RUN, 0)
    assert source.coverage_unfinished == (MARKER,)
    assert source.coverage_identities_unverified == ("sqli",)
    assert not any(U1 in item or U4 in item for item in source.coverage_unfinished)
    # The stored decision is not rewritten, and a decision that calls the rule verified is refused.
    assert json.loads(decision_row(path, built.saved["id"])[3]) == built.saved
    rewrite(path, built.saved["id"], lambda body: body["validations"].update(
        coverage_sqli="valid",
    ))
    _assert_invalid(path, RUN, 0)


def test_r7b_downgrade_is_per_check_and_selected_rule_stays_refused(tmp_path):
    built = _mixed(tmp_path)
    path = built.copy(tmp_path)
    _damage(path, "empty")
    source = _read(path, RUN, 0)
    assert source.coverage_identities_unverified == ("sqli",)
    assert source.coverage_unfinished == tuple(sorted(
        [*items(B1, BGAP, check="bola"), MARKER]
    ))
    forged = built.copy(tmp_path, "selected")
    _damage(forged, "empty")
    rewrite(forged, built.saved["id"], lambda body: body["selected"].update(
        coverage_sqli=digest(SQLI_OPEN),
    ))
    _assert_invalid(forged, RUN, 0)


# --- Astra rev-3 P1: receipt selection ---------------------------------------------------------


def _with_history(tmp_path, built):
    """The same archive after an operator note, so revision 0 is a historical revision."""
    result = built.store.correct(
        RUN, built.saved["id"], reason="operator note", assessment="incomplete",
    )
    assert not result["conflict"]
    return result["decision"]


def _skew_selected(path, decision_ids, how):
    """Change the selected receipt's row AND every decision entry, consistently."""
    column, value, key, entry_value = {
        "origin": ("origin", "other-run", "origin", "other-run"),
        "attempt": ("attempt", "scope:" + "0" * 64, "attempt", "scope:" + "0" * 64),
        "unperformed": ("completed", 0, "performed", False),
    }[how]
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(f"UPDATE receipts SET {column}=? WHERE artifact='coverage_sqli'", (value,))

    def change(body):
        for entry in body["receipts"]:
            if entry["artifact"] == "coverage_sqli":
                entry[key] = entry_value

    for decision_id in decision_ids:
        rewrite(path, decision_id, change)


@pytest.mark.parametrize("how", ["origin", "attempt", "unperformed"])
def test_selected_receipt_must_be_eligible_on_initial_and_historical_revisions(tmp_path, how):
    # Astra impl review P1 (D-7): the stored row and its entry agree and the bytes are intact,
    # but settlement.evaluate could never have selected this receipt (wrong origin, another
    # scope attempt, unperformed). Before the fix both copies imported as achieved.
    built = build(tmp_path, [sqli(SQLI_CLOSED)])
    assert built.saved["objective_outcome"] == "achieved"
    control = built.copy(tmp_path, "control")
    assert _read(control, RUN, 0).coverage_unfinished == ()
    initial = built.copy(tmp_path, "initial")
    _skew_selected(initial, [built.saved["id"]], how)
    _assert_invalid(initial, RUN, 0)
    head = _with_history(tmp_path, built)
    history = built.copy(tmp_path, "history")
    for revision in (0, 1):
        assert _read(history, RUN, revision).coverage_unfinished == ()
    _skew_selected(history, [built.saved["id"], head["id"]], how)
    for revision in (0, 1):
        _assert_invalid(history, RUN, revision)


def test_a_correction_cannot_conceal_an_invalid_root_settlement(tmp_path):
    # Astra impl review P1 (D-7): the root keeps its open IDs and its precedence reason but
    # claims complete/achieved. Before the fix revision 0 was refused and revision 1 accepted.
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    head = _with_history(tmp_path, built)
    assert head["reason"] == "operator note" and built.saved["reason"] == "coverage_unfinished"
    control = built.copy(tmp_path, "control")
    for revision in (0, 1):
        assert _read(control, RUN, revision).coverage_unfinished == tuple(sorted(items(U1, U4)))
    corrupted = built.copy(tmp_path, "corrupted")

    def promote(body):
        body["assessment"], body["objective_outcome"] = "complete", "achieved"

    rewrite(corrupted, built.saved["id"], promote)
    for revision in (0, 1):
        _assert_invalid(corrupted, RUN, revision)


@pytest.mark.parametrize("change", ["outcome_only", "assessment_only"])
def test_a_root_whose_outcome_contradicts_its_assessment_is_refused_from_every_revision(
    tmp_path, change,
):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    head = _with_history(tmp_path, built)
    path = built.copy(tmp_path)

    def corrupt(body):
        if change == "outcome_only":
            body["objective_outcome"] = "achieved"
        else:
            body["assessment"] = "complete"

    rewrite(path, built.saved["id"], corrupt)
    for revision in (0, 1):
        _assert_invalid(path, RUN, revision)
    # The legitimate correction itself still reads with its own operator text.
    assert head["reason"] == "operator note"


SQLI_PLACEHOLDER = "sqli_5555555555555555"
BAD_SQLI_LEDGERS = {
    "header_only": ledger(),
    "placeholder_only": ledger((SQLI_PLACEHOLDER, "out_of_scope", "location_out_of_scope", "", "")),
    "gap_with_units": ledger(closed_unit(PASS), gap(GAP)),
}


def _stored_receipt(path):
    with closing(sqlite3.connect(path)) as db:
        return db.execute(
            "SELECT data,disposition FROM receipts WHERE artifact='coverage_sqli'"
        ).fetchone()


@pytest.mark.parametrize("shape", sorted(BAD_SQLI_LEDGERS))
def test_an_unassessed_sqli_ledger_never_settles_achieved_from_receipt_to_import(tmp_path, shape):
    # Astra impl review P1 (D-1/D-2): a header-only (formerly valid_empty) or placeholder-only
    # (formerly valid) SQLi ledger closed the rule with zero assessed query units. Through
    # SettlementStore.receive -> settle -> publish_summary -> offline import it now stays open.
    built = build(tmp_path, [sqli(BAD_SQLI_LEDGERS[shape])])
    assert built.saved["validations"].get("coverage_sqli") not in ("valid", "valid_empty")
    assert "coverage_sqli" not in built.saved["selected"]
    assert (built.saved["assessment"], built.saved["objective_outcome"]) == (
        "incomplete", "incomplete",
    )
    assert built.saved["coverage_unfinished"] == [MARKER]
    path = built.copy(tmp_path)
    assert _stored_receipt(path)[0] == b""  # the writer does not archive a non-ledger
    source = _read(path, RUN, 0)
    assert source.coverage_unfinished == (MARKER,) and source.objective_outcome != "achieved"
    with pytest.raises(ValueError, match="unfinished mandatory work|unverified coverage"):
        built.store.correct(RUN, built.saved["id"], reason="promote", assessment="complete")


@pytest.mark.parametrize("shape", sorted(BAD_SQLI_LEDGERS))
def test_a_forged_archive_selecting_an_unassessed_sqli_ledger_is_refused(tmp_path, shape):
    # The reader re-applies the shared shape check: an archive whose stored bytes, claimed
    # digest, decision entry and selected digest all name such a ledger is inconsistent.
    built = build(tmp_path, [sqli(SQLI_CLOSED)])
    assert built.saved["objective_outcome"] == "achieved"
    path = built.copy(tmp_path)
    data = BAD_SQLI_LEDGERS[shape]
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE receipts SET data=?,claimed=? WHERE artifact='coverage_sqli'",
            (data, digest(data)),
        )

    def change(body):
        body["selected"]["coverage_sqli"] = digest(data)
        for entry in body["receipts"]:
            entry["sha256"] = digest(data)

    rewrite(path, built.saved["id"], change)
    _assert_invalid(path, RUN, 0)


def test_the_bola_ledger_keeps_its_established_empty_and_closed_behaviour(tmp_path):
    # The SQLi shape rule does not touch BOLA: a header-only BOLA ledger is still valid_empty.
    built = build(tmp_path, [bola(ledger())], (BOLA,))
    assert built.saved["validations"]["coverage_bola"] == "valid_empty"
    assert built.saved["objective_outcome"] == "achieved"
    assert _read(built.copy(tmp_path), RUN, 0).coverage_unfinished == ()


def test_closed_then_open_receipts_use_the_selected_closed_hash(tmp_path):
    built = build(tmp_path, [sqli(SQLI_CLOSED), sqli(SQLI_OPEN)])
    assert built.saved["selected"] == {"coverage_sqli": digest(SQLI_CLOSED)}
    assert built.saved["assessment"] == "complete" and not built.saved.get("unfinished")
    source = _read(built.copy(tmp_path), RUN, 0)
    assert source.coverage_unfinished == () and source.coverage_identities_unverified == ()
    head = _with_history(tmp_path, built)
    path = built.copy(tmp_path, "history")
    for revision, identifier in ((0, built.saved["id"]), (1, head["id"])):
        source = _read(path, RUN, revision)
        assert source.decision_id == identifier and source.coverage_unfinished == ()
    # Items on a selected closed ledger are refused even though a later open one exists.
    forced = build(
        tmp_path / "f", [sqli(SQLI_CLOSED), sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4),
    )
    _assert_invalid(forced.copy(tmp_path, "forced"), RUN, 0)


def test_two_distinct_closed_receipts_accept_the_generic_marker(tmp_path):
    built = build(tmp_path, [sqli(SQLI_CLOSED), sqli(SQLI_CLOSED_2)])
    assert built.saved["validations"] == {"coverage_sqli": "valid"}
    assert built.saved["selected"] == {} and built.saved["reason"] == "coverage_unfinished"
    assert built.saved["coverage_unfinished"] == [MARKER]
    head = _with_history(tmp_path, built)
    path = built.copy(tmp_path)
    for revision, identifier in ((0, built.saved["id"]), (1, head["id"])):
        source = _read(path, RUN, revision)
        assert source.decision_id == identifier
        assert source.coverage_unfinished == (MARKER,)
        assert source.coverage_identities_unverified == ()
    # Open rows were never part of a conflict between closed ledgers.
    forced = build(
        tmp_path / "f", [sqli(SQLI_CLOSED), sqli(SQLI_CLOSED_2)], coverage_unfinished=items(U1),
    )
    _assert_invalid(forced.copy(tmp_path, "forced"), RUN, 0)


def test_two_distinct_open_ledgers_withhold_identities(tmp_path):
    built = build(tmp_path, [sqli(SQLI_OPEN), sqli(SQLI_OPEN_2)], coverage_unfinished=items(U2))
    assert built.saved["validations"] == {"coverage_sqli": "invalid"}
    head = _with_history(tmp_path, built)
    path = built.copy(tmp_path)
    for revision, identifier in ((0, built.saved["id"]), (1, head["id"])):
        source = _read(path, RUN, revision)
        assert source.decision_id == identifier
        assert source.coverage_unfinished == (MARKER,)
        assert source.coverage_identities_unverified == ("sqli",)
    # One open ledger among invalid receipts is still attributable: its set must match.
    single = build(
        tmp_path / "s", [sqli(SQLI_OPEN), sqli(SQLI_OPEN_2, OTHER_ATTEMPT)],
        coverage_unfinished=items(U1, U4),
    )
    assert _read(single.copy(tmp_path, "single"), RUN, 0).coverage_unfinished == tuple(
        sorted(items(U1, U4))
    )
    wrong = build(
        tmp_path / "w", [sqli(SQLI_OPEN), sqli(SQLI_OPEN_2, OTHER_ATTEMPT)],
        coverage_unfinished=items(U2),
    )
    _assert_invalid(wrong.copy(tmp_path, "wrong"), RUN, 0)


def test_one_open_ledger_refuses_a_marker_that_hides_its_rows(tmp_path):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    _assert_invalid(_forge(tmp_path, built, coverage=[MARKER]), RUN, 0)


# --- R8: corrections to complete ---------------------------------------------------------------


@pytest.mark.parametrize("case", ["r1", "r4"])
def test_r8_complete_correction_is_refused_and_ledger_rows_do_not_change(tmp_path, case):
    if case == "r1":
        built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    else:
        built = build(
            tmp_path, [bola(BOLA_OPEN)], (BOLA,), coverage_unfinished=items(B1, BGAP, check="bola"),
        )
    before = decision_row(built.original, built.saved["id"])
    history = RunDB(built.original).history(RUN)
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        built.store.correct(RUN, built.saved["id"], reason="promote", assessment="complete")
    assert decision_row(built.original, built.saved["id"]) == before
    assert RunDB(built.original).history(RUN) == history
    with closing(sqlite3.connect(built.original)) as db:
        assert db.execute("SELECT count(*) FROM decisions").fetchone() == (1,)


# --- R10: corrections -------------------------------------------------------------------------


def _corrected(tmp_path, levels=1):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    heads = [built.saved]
    for number in range(levels):
        result = built.store.correct(
            RUN, heads[-1]["id"], reason=f"operator note {number}", assessment="incomplete",
        )
        assert result["conflict"] is False
        heads.append(result["decision"])
    return built, heads


def test_r10_both_revisions_read_with_distinct_reasons_and_identical_identities(tmp_path):
    built, heads = _corrected(tmp_path)
    path = built.copy(tmp_path)
    root, head = (_read(path, RUN, number) for number in (0, 1))
    assert root.decision_id == heads[0]["id"] != head.decision_id == heads[1]["id"]
    assert (heads[0]["reason"], heads[1]["reason"]) == ("coverage_unfinished", "operator note 0")
    for field in ("unfinished", "coverage_unfinished", "file_download_unfinished"):
        assert getattr(root, field) == getattr(head, field)
    assert root.coverage_unfinished == tuple(sorted(items(U1, U4)))


def test_r10_three_level_chain_reads_every_revision(tmp_path):
    built, heads = _corrected(tmp_path, 2)
    path = built.copy(tmp_path)
    sources = [_read(path, RUN, number) for number in range(3)]
    assert [source.decision_id for source in sources] == [head["id"] for head in heads]
    assert len({source.coverage_unfinished for source in sources}) == 1
    assert len({head["reason"] for head in heads}) == 3


def test_r10_a_correction_may_move_a_run_with_no_open_work_to_incomplete(tmp_path):
    built = build(tmp_path, [sqli(SQLI_CLOSED)])
    head = _with_history(tmp_path, built)
    assert (head["assessment"], head["objective_outcome"]) == ("incomplete", "incomplete")
    path = built.copy(tmp_path)
    assert _read(path, RUN, 1).objective_outcome == "incomplete"
    assert _read(path, RUN, 0).objective_outcome == "achieved"


def _break(tmp_path, change, *, target="head", name="broken", levels=1):
    built, heads = _corrected(tmp_path / name, levels)
    path = built.copy(tmp_path, name)
    identifier = heads[-1]["id"] if target == "head" else heads[0]["id"]
    if callable(change):
        rewrite(path, identifier, change)
    return built, heads, path


def _head_change(**fields):
    def change(body):
        body.update(fields)
    return change


R10A = {
    "added-id": lambda body: body.update(
        unfinished=sorted({*body["unfinished"], "sqli:" + U3}),
        coverage_unfinished=sorted({*body["coverage_unfinished"], "sqli:" + U3}),
    ),
    "removed-id": lambda body: body.update(
        unfinished=body["unfinished"][:1], coverage_unfinished=body["coverage_unfinished"][:1],
    ),
    "cutoff": _head_change(cutoff=7),
    "validations": lambda body: body["validations"].update(coverage_sqli="valid"),
    "status": _head_change(status="failed", objective_outcome="failed"),
    "stop_reason": _head_change(stop_reason="planner_error"),
    "criteria-hash": _head_change(criteria_hash="1" * 64),
    "version": _head_change(version="csv-summary-v1"),
    "coverage": lambda body: body.update(coverage={"sqli": {}}),
    "complete-with-open-items": _head_change(assessment="complete", objective_outcome="achieved"),
    "outcome-not-derived": _head_change(objective_outcome="achieved"),
    "empty-reason": _head_change(reason="   "[:0]),
    "oversized-reason": _head_change(reason="x" * 4097),
    "run": _head_change(run="other-run"),
}


@pytest.mark.parametrize("case", sorted(R10A))
def test_r10a_head_decision_that_departs_from_its_parent_is_refused(tmp_path, case):
    built, heads, path = _break(tmp_path, R10A[case], name=case)
    _assert_invalid(path, RUN, 1)
    # The untouched first settlement of the same copy is still readable.
    if case not in {"run"}:
        assert _read(path, RUN, 0).decision_id == heads[0]["id"]


def test_r10a_missing_parent_and_cyclic_chain_are_refused(tmp_path):
    built, heads = _corrected(tmp_path / "a")
    path = built.copy(tmp_path, "missing")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM decisions WHERE id=?", (heads[0]["id"],))
    _assert_invalid(path, RUN, 1)
    cyclic = built.copy(tmp_path, "cycle")
    with closing(sqlite3.connect(cyclic)) as db, db:
        (text,) = db.execute("SELECT body FROM decisions WHERE id=?", (heads[0]["id"],)).fetchone()
        body = dict(json.loads(text), parent=heads[1]["id"])
        db.execute(
            "UPDATE decisions SET parent=?,body=? WHERE id=?",
            (heads[1]["id"], canonical(body), heads[0]["id"]),
        )
    _assert_invalid(cyclic, RUN, 1)


def test_r10a_three_level_chain_checks_every_link(tmp_path):
    built, heads = _corrected(tmp_path / "a", 2)
    path = built.copy(tmp_path, "middle")
    rewrite(path, heads[1]["id"], _head_change(cutoff=7))
    _assert_invalid(path, RUN, 2)
    _assert_invalid(path, RUN, 1)
    assert _read(path, RUN, 0)


def test_r10a_root_reason_departing_from_the_precedence_refuses_the_chain(tmp_path):
    built, heads = _corrected(tmp_path / "a")
    path = built.copy(tmp_path)
    rewrite(path, heads[0]["id"], _head_change(reason="required_work_unfinished"))
    _assert_invalid(path, RUN, 1)
    _assert_invalid(path, RUN, 0)


def test_r10b_first_settlement_reason_is_never_free_text(tmp_path):
    built, heads = _corrected(tmp_path)
    path = built.copy(tmp_path)
    rewrite(path, heads[0]["id"], _head_change(reason="operator wrote this"))
    _assert_invalid(path, RUN, 0)
    _assert_invalid(path, RUN, 1)


def test_r10_precedence_follows_the_branches_of_a_first_settlement(tmp_path):
    built = build(
        tmp_path, [sqli(SQLI_OPEN)], (SQLI, DOWNLOAD), status="failed", stop="planner_error",
        unfinished=["review"], coverage_unfinished=items(U1, U4),
        file_download_unfinished=["fd-intent"],
    )
    path = built.copy(tmp_path)
    fullreport(path, [{"intent_id": "fd-intent", "reason": "download_incomplete"}])
    assert built.saved["reason"] == "required_work_unfinished"
    assert _read(path, RUN, 0).file_download_unfinished == ("fd-intent",)
    for reason in ("file_download_unfinished", "coverage_unfinished", "verified"):
        bad = built.copy(tmp_path, reason)
        fullreport(bad, [{"intent_id": "fd-intent", "reason": "download_incomplete"}])
        rewrite(bad, built.saved["id"], _head_change(reason=reason))
        _assert_invalid(bad, RUN, 0)


# --- structure of the result -------------------------------------------------------------------


def test_new_fields_default_so_older_constructions_and_replace_keep_working(tmp_path):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    source = _read(built.copy(tmp_path), RUN, 0)
    copy = replace(source, evidence=())
    assert copy.coverage_unfinished == source.coverage_unfinished
    legacy = build(tmp_path / "legacy", [], (Rule("table", "csv", columns=("name",)),),
                   status="failed", stop="planner_error")
    old = _read(legacy.copy(tmp_path, "legacy-copy"), RUN, 0)
    assert (old.coverage_unfinished, old.file_download_unfinished) == ((), ())
    assert old.coverage_identities_unverified == ()


def test_reading_does_not_touch_the_copy_and_rejects_a_wrong_hash(tmp_path):
    built = build(tmp_path, [sqli(SQLI_OPEN)], coverage_unfinished=items(U1, U4))
    path = built.copy(tmp_path)
    before = directory_snapshot(path.parent)
    with pytest.raises(AssessmentSourceError):
        read_assessment_source(path, run_id=RUN, revision=0, expected_sha256="0" * 64)
    assert directory_snapshot(path.parent) == before


# --- R9: terminal facts of the initialization ---------------------------------------------------


def _terminal_facts(tmp_path, built, name):
    origin = built.copy(tmp_path, name)
    private = tmp_path / ("private-" + name)
    request = _approved_input(origin, private, _read(origin, RUN, 0))
    path = tmp_path / (name + "-evaluation.db")
    result = _initialize(private, path, request)
    ((facts,),) = _rows(
        path, "SELECT source_terminal_facts FROM runs WHERE run=?", (result.run_id,),
    )
    return json.loads(facts), facts


def test_r9_terminal_facts_carry_coverage_keys_only_for_coverage_runs(tmp_path):
    table = Rule("table", "csv", columns=("name",))
    legacy = build(tmp_path / "l", [], (table,), status="failed", stop="planner_error",
                   unfinished=["review"])
    facts, text = _terminal_facts(tmp_path, legacy, "legacy")
    assert text == '{"required_work":["review"],"status":"failed","stop_reason":"planner_error"}'
    plain = build(
        tmp_path / "p", [sqli(SQLI_OPEN)], status="failed", stop="planner_error",
        coverage_unfinished=items(U1, U4),
    )
    facts, _ = _terminal_facts(tmp_path, plain, "coverage")
    assert facts == {
        "coverage_unfinished": sorted(items(U1, U4)), "required_work": ["review"],
        "status": "failed", "stop_reason": "planner_error",
    }


@pytest.mark.parametrize("bad_completed", ["false", 2, 0])
def test_selected_receipt_requires_strict_integer_completed_flag_across_revisions(
    tmp_path, bad_completed,
):
    # Astra final re-review P1 (D-7): stored receipts.completed must be strict integer {0, 1}
    # matching entry["performed"]. Text 'false' and integer 2 must fail on standalone rev 0,
    # historical rev 0, and corrected rev 1.
    standalone = build(tmp_path / "standalone", [sqli(SQLI_CLOSED)])
    assert _read(standalone.copy(tmp_path, "standalone-ok"), RUN, 0).objective_outcome == "achieved"
    bad_standalone = standalone.copy(tmp_path, f"standalone-{bad_completed}")
    with sqlite3.connect(bad_standalone) as conn:
        conn.execute("UPDATE receipts SET completed=? WHERE run=?", (bad_completed, RUN))
    _assert_invalid(bad_standalone, RUN, 0)

    with_corr = build(tmp_path / "corr", [sqli(SQLI_CLOSED)])
    with_corr.store.correct(
        RUN, with_corr.saved["id"], reason="operator note", assessment="incomplete",
    )
    ok_corr = with_corr.copy(tmp_path, "corr-ok")
    assert _read(ok_corr, RUN, 0).objective_outcome == "achieved"
    assert _read(ok_corr, RUN, 1).objective_outcome == "incomplete"
    bad_corr = with_corr.copy(tmp_path, f"corr-{bad_completed}")
    with sqlite3.connect(bad_corr) as conn:
        conn.execute("UPDATE receipts SET completed=? WHERE run=?", (bad_completed, RUN))
    for revision in (0, 1):
        _assert_invalid(bad_corr, RUN, revision)


# --- BOLA items of a run without any coverage_ledger rule ------------------------------------
# Contract owner: report/assessment_source.py. A guidance-selected BOLA assessment (no
# coverage_checks) settles its open items into `unfinished` under reason coverage_unfinished and
# writes no `coverage_unfinished` key (engine/runtime.py, settlement.settle). Observed in the
# live run bank-full-checklist-basalt-qwen4-oracle-2f9eac8e, whose read failed before the fix.

UNLEDGERED = {
    "bola_2158a3b400a9e6ae": "bola_post_lead_review",
    "bola_a52994e94a6d9da8": "bola_candidate_unassessed",
    "worker-1:call_70d484875bfc4bb0a2c6adf3": "bola_inventory_unfinished",
    "bola-inventory-partial:worker-1": "bola_inventory_partial",
}


def _unledgered(tmp_path, **kwargs):
    built = build(tmp_path, [], (), coverage_unfinished=list(UNLEDGERED), **kwargs)
    assert "coverage_unfinished" not in built.saved
    assert built.saved["unfinished"] == sorted(UNLEDGERED)
    assert built.saved["reason"] == "coverage_unfinished"
    return built


def _records(items=UNLEDGERED):
    return [{"intent_id": item, "reason": reason} for item, reason in items.items()]


@pytest.mark.parametrize("status,stop,required", [
    ("failed", "planner_error", ("review",)),
    ("completed", "planner_completed", ()),
])
def test_unledgered_bola_items_are_read_as_coverage_apart_from_required_work(
    tmp_path, status, stop, required,
):
    built = _unledgered(tmp_path, status=status, stop=stop)
    path = built.copy(tmp_path)
    fullreport(path, _records())
    before = directory_snapshot(path.parent)
    source = _read(path, RUN, 0)
    assert source.coverage_unfinished == tuple(sorted(UNLEDGERED))
    assert source.unfinished == required
    assert source.file_download_unfinished == source.contract_unfinished == ()
    assert source.coverage_identities_unverified == ()
    assert source.objective_outcome == ("failed" if status == "failed" else "incomplete")
    assert directory_snapshot(path.parent) == before
    assert read_assessment_source(
        path, run_id=RUN, revision=0, expected_sha256=source.snapshot_sha256,
        with_provenance=True,
    ).coverage_unfinished == source.coverage_unfinished


def test_unledgered_bola_item_without_a_matching_bola_record_is_refused(tmp_path):
    built = _unledgered(tmp_path, status="failed", stop="planner_error")
    first = next(iter(UNLEDGERED))
    rest = {item: reason for item, reason in UNLEDGERED.items() if item != first}
    for name, records in (
        # The terminal receipt lists no incomplete work at all.
        ("no-records", None),
        ("missing", _records(rest)),
        ("other-reason", _records(rest | {first: "budget"})),
        ("required-reason", _records(rest | {first: "required_work_unfinished"})),
        ("other-intent", [*_records(rest), {"intent_id": "bola_ffffffffffffffff",
                                            "reason": UNLEDGERED[first]}]),
    ):
        path = built.copy(tmp_path, name)
        if records is not None:
            fullreport(path, records)
        _assert_invalid(path, RUN, 0)


@pytest.mark.parametrize("forged", [
    "bola_ffffffffffffffff", "anything", "sqli:" + U1, "coverage:coverage_bola:unverified",
])
def test_unledgered_run_refuses_a_forged_unfinished_id(tmp_path, forged):
    built = _unledgered(tmp_path, status="failed", stop="planner_error")
    path = built.copy(tmp_path)
    fullreport(path, _records())
    rewrite(path, built.saved["id"], lambda body: body.update(
        unfinished=sorted([*body["unfinished"], forged])
    ))
    _assert_invalid(path, RUN, 0)
    # The same ID is accepted only with its own BOLA record: the refusal is about backing.
    backed = built.copy(tmp_path, "backed")
    fullreport(backed, [*_records(), {"intent_id": forged, "reason": "bola_candidate_limit"}])
    rewrite(backed, built.saved["id"], lambda body: body.update(
        unfinished=sorted([*body["unfinished"], forged])
    ))
    assert forged in _read(backed, RUN, 0).coverage_unfinished


def test_unledgered_run_still_refuses_coverage_keys_and_an_achieved_outcome(tmp_path):
    built = _unledgered(tmp_path)
    for name, change in (
        ("key", lambda body: body.update(coverage_unfinished=sorted(UNLEDGERED))),
        ("achieved", lambda body: body.update(objective_outcome="achieved")),
        ("complete", lambda body: body.update(
            objective_outcome="achieved", assessment="complete",
        )),
    ):
        path = built.copy(tmp_path, name)
        fullreport(path, _records())
        rewrite(path, built.saved["id"], change)
        _assert_invalid(path, RUN, 0)


def test_unledgered_required_work_key_is_not_reclassified_by_a_bola_record(tmp_path):
    # A declared required_work key stays required work even if a BOLA record names it.
    built = build(
        tmp_path, [], (), status="failed", stop="planner_error", unfinished=["review"],
        coverage_unfinished=list(UNLEDGERED),
    )
    assert built.saved["reason"] == "required_work_unfinished"
    path = built.copy(tmp_path)
    fullreport(path, [*_records(), {"intent_id": "review", "reason": "bola_candidate_limit"}])
    source = _read(path, RUN, 0)
    assert source.unfinished == ("review",)
    assert source.coverage_unfinished == tuple(sorted(UNLEDGERED))


# --- contract run with a guidance-selected BOLA assessment and no coverage ledger ---------------
#
# contract_checks together with the bola guidance (and no coverage_checks) settles the engine's
# open BOLA items into `unfinished` under reason coverage_unfinished, next to the contract items,
# and still writes no `coverage_unfinished` key. Observed in the live run
# bank-full-checklist-basalt-qwen4-oracle-bdb641b8: the reason check of the settlement chain
# counted the record-backed BOLA items as required work and refused the whole archive.

CONTRACT_ITEM = "contract:DC-01"


def _contract_bola(
    tmp_path, *, status="failed", contract_open=True, bola=UNLEDGERED, records=None, **settle,
):
    """A published contract run whose settlement also carries unledgered BOLA items."""
    root = tmp_path / "original"
    root.mkdir(parents=True)
    rows = run_rows()
    if contract_open:
        respond(rows[1], 500)  # unmatched: the decided contract item stays open
    store, evaluation = contract_store(
        root, parse_catalog(contract_catalog(DC01, claim="advisory")), rows,
    )
    saved = contract_settle(
        store, evaluation, status=status,
        planner_outcome="achieved" if status == "completed" else None,
        coverage_unfinished=list(bola), **settle,
    )
    assert "coverage_unfinished" not in saved
    RunDB(store.path).publish_summary(EngineRunResult(
        CONTRACT_RUN, ObjectiveSpec(
            "Assess contracts and BOLA",
            required_work={} if status == "completed" else {"review": ("intent-a",)},
        ),
        RunLifecycleStatus(status),
        EngineStopReason("planner_completed" if status == "completed" else "planner_error"),
        ExplorationState(run_id=CONTRACT_RUN), settlement=saved,
    ))
    fullreport(store.path, _records(bola) if records is None else records, run=CONTRACT_RUN)
    return Built(store, saved, root)


@pytest.mark.parametrize("status,required", [("failed", ("review",)), ("completed", ())])
def test_contract_run_reads_unledgered_bola_items_as_coverage(tmp_path, status, required):
    built = _contract_bola(tmp_path, status=status)
    assert built.saved["reason"] == "coverage_unfinished"
    assert built.saved["contract_unfinished"] == [CONTRACT_ITEM]
    assert built.saved["unfinished"] == sorted([*UNLEDGERED, CONTRACT_ITEM])
    path = built.copy(tmp_path)
    before = directory_snapshot(path.parent)
    source = _read(path, CONTRACT_RUN, 0)
    assert source.coverage_unfinished == tuple(sorted(UNLEDGERED))
    assert source.contract_unfinished == (CONTRACT_ITEM,)
    assert source.unfinished == required
    assert source.file_download_unfinished == ()
    assert source.objective_outcome == ("failed" if status == "failed" else "incomplete")
    assert directory_snapshot(path.parent) == before
    assert read_assessment_source(
        path, run_id=CONTRACT_RUN, revision=0, expected_sha256=source.snapshot_sha256,
        with_provenance=True,
    ).coverage_unfinished == source.coverage_unfinished


def test_contract_run_with_only_bola_items_open_reads_coverage_unfinished(tmp_path):
    built = _contract_bola(tmp_path, status="completed", contract_open=False)
    assert built.saved["reason"] == "coverage_unfinished"
    assert built.saved["contract_unfinished"] == []
    source = _read(built.copy(tmp_path), CONTRACT_RUN, 0)
    assert source.coverage_unfinished == tuple(sorted(UNLEDGERED))
    assert source.contract_unfinished == ()


def test_contract_run_bola_item_without_a_matching_bola_record_is_refused(tmp_path):
    first = next(iter(UNLEDGERED))
    rest = {item: reason for item, reason in UNLEDGERED.items() if item != first}
    for name, records in (
        ("no-records", []),
        ("missing", _records(rest)),
        ("other-reason", _records(rest | {first: "budget"})),
        ("required-reason", _records(rest | {first: "required_work_unfinished"})),
    ):
        built = _contract_bola(tmp_path / name, records=records)
        _assert_invalid(built.copy(tmp_path / name), CONTRACT_RUN, 0)


@pytest.mark.parametrize("forged", ["bola_ffffffffffffffff", "anything", "contract:forged"])
def test_contract_run_refuses_a_forged_unfinished_id(tmp_path, forged):
    def add(body):
        body.update(unfinished=sorted([*body["unfinished"], forged]))

    built = _contract_bola(tmp_path)
    path = built.copy(tmp_path)
    rewrite(path, built.saved["id"], add)
    _assert_invalid(path, CONTRACT_RUN, 0)
    # The same ID is accepted only with its own BOLA record: the refusal is about backing.
    backed = built.copy(tmp_path, "backed")
    fullreport(
        backed, [*_records(), {"intent_id": forged, "reason": "bola_candidate_limit"}],
        run=CONTRACT_RUN,
    )
    rewrite(backed, built.saved["id"], add)
    assert forged in _read(backed, CONTRACT_RUN, 0).coverage_unfinished


@pytest.mark.parametrize("reason", [
    "contract_unfinished", "required_work_unfinished", "file_download_unfinished", "free text",
])
def test_contract_run_reason_must_follow_the_settlement_precedence(tmp_path, reason):
    built = _contract_bola(tmp_path)
    path = built.copy(tmp_path)
    rewrite(path, built.saved["id"], lambda body: body.update(reason=reason))
    _assert_invalid(path, CONTRACT_RUN, 0)


def test_contract_only_run_cannot_claim_the_coverage_reason(tmp_path):
    # Without a BOLA item the first settlement's reason stays contract_unfinished.
    built = _contract_bola(tmp_path, status="completed", bola={})
    assert built.saved["reason"] == "contract_unfinished"
    path = built.copy(tmp_path)
    assert _read(path, CONTRACT_RUN, 0).coverage_unfinished == ()
    forged = built.copy(tmp_path, "forged")
    rewrite(forged, built.saved["id"], lambda body: body.update(reason="coverage_unfinished"))
    _assert_invalid(forged, CONTRACT_RUN, 0)


def test_contract_run_required_work_still_outranks_bola_and_contract_items(tmp_path):
    built = _contract_bola(tmp_path, unfinished=["review"])
    assert built.saved["reason"] == "required_work_unfinished"
    path = built.copy(tmp_path)
    source = _read(path, CONTRACT_RUN, 0)
    assert source.unfinished == ("review",)
    assert source.coverage_unfinished == tuple(sorted(UNLEDGERED))
    assert source.contract_unfinished == (CONTRACT_ITEM,)
    # Required work cannot be relabelled as coverage to soften the reason.
    forged = built.copy(tmp_path, "forged")
    rewrite(forged, built.saved["id"], lambda body: body.update(reason="coverage_unfinished"))
    _assert_invalid(forged, CONTRACT_RUN, 0)
