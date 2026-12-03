"""Correction guard for the verifier producers (design "탐색형 점검 커버리지 정산 설계" Q3).

Contract (user decision of 12월 3일, defect register required_work entry): a run whose
xss_verifier or file_download_verifier rule the settlement did not verify cannot be corrected
to complete, by `SettlementStore.correct` or by `run_db.publish_correction` directly. "Verified"
is the settlement's own rule for every guarded producer: the rule's receipt validation is
`valid` or `valid_empty` and the artifact is selected (`settlement.unverified_guarded_rules`).
What it protects against: an operator publishing `achieved` (exit code 0) for a run in which
the built-in verifier never attested an execution or download chain. A verified run keeps the
ordinary correction path, and an incomplete note is always allowed. The first settlement is
unchanged. Offline only: no model, network, target or experiment run.
"""

import json
import sqlite3
from contextlib import closing

import pytest

from base_harness.app import _write_engine_reports
from base_harness.engine import RunManager
from base_harness.run_db import NAME, RunDB, publish_correction
from base_harness.settlement import (
    FILE_DOWNLOAD_VERIFICATION_ARTIFACT,
    FILE_DOWNLOAD_VERIFICATION_COLUMNS,
    XSS_EXECUTION_ARTIFACT,
    XSS_EXECUTION_COLUMNS,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    digest,
)
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
)

XSS = Rule(XSS_EXECUTION_ARTIFACT, "csv", columns=XSS_EXECUTION_COLUMNS, producer="xss_verifier")
DOWNLOAD = Rule(
    FILE_DOWNLOAD_VERIFICATION_ARTIFACT, "csv", columns=FILE_DOWNLOAD_VERIFICATION_COLUMNS,
    producer="file_download_verifier",
)
TABLE = Rule("table", "csv", columns=("name",))
VERIFIERS = pytest.mark.parametrize("rule", [XSS, DOWNLOAD], ids=["xss", "file_download"])


def _csv(rule, *rows):
    return ("\r\n".join(",".join(row) for row in (rule.columns, *rows)) + "\r\n").encode()


class _VerifierEngine:
    """Custom engine that files the verifier receipt as given; the settlement judges it."""

    def __init__(self, rule, data=None):
        self.rule, self.data = rule, data

    def run(self, spec, *, run_id, settlement_store, **kwargs):
        if self.data is not None:
            settlement_store.receive(
                run_id, self.rule.artifact, origin=run_id, attempt="verifier",
                sha256=digest(self.data), completed=True, data=self.data,
            )
        return EngineRunResult(run_id, spec, RunLifecycleStatus.COMPLETED,
                               EngineStopReason.PLANNER_COMPLETED, ExplorationState(run_id))


def _run(tmp_path, rule, data):
    """A completed run with the verifier rule and a missing table, settled and published."""
    manager = RunManager(
        lambda *_: _VerifierEngine(rule, data), out_dir=tmp_path,
        on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        manager.run(ObjectiveSpec("offline verifier", criteria=Criteria((rule, TABLE))),
                    run_id="job")
    finally:
        manager.shutdown()
    store = SettlementStore(tmp_path / "job" / NAME)
    return store.read("job"), store


def _head_json(path):
    with closing(sqlite3.connect(path)) as db:
        return json.loads(db.execute(
            "SELECT json FROM public_reports JOIN archive ON revision=head WHERE run='job'"
        ).fetchone()[0])


def _publish_complete(path, parent):
    """Write a complete correction as the ledger writer does, then publish it directly."""
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        (body,) = db.execute("SELECT body FROM decisions WHERE id=?", (parent,)).fetchone()
        decision = json.loads(body)
        decision.update(parent=parent, id=f"forged-{parent}", reason="review",
                        assessment="complete", objective_outcome="achieved")
        db.execute("INSERT INTO decisions VALUES(?,?,?,?)",
                   (decision["id"], "job", parent, canonical(decision)))
        db.execute("UPDATE runs SET current=? WHERE run='job'", (decision["id"],))
        publish_correction(db, "job", decision)


@VERIFIERS
@pytest.mark.parametrize("receipt", ["none", "header_only"])
def test_unverified_verifier_rule_cannot_be_corrected_to_complete(tmp_path, rule, receipt):
    data = _csv(rule) if receipt == "header_only" else None
    decision, store = _run(tmp_path, rule, data)
    # The first settlement is the ordinary one: incomplete, no unfinished list to block on.
    assert decision["validations"][rule.artifact] == ("invalid" if data else "missing")
    assert (decision["reason"], decision["objective_outcome"]) == (
        "required_evidence_unverified", "incomplete",
    )
    assert not decision.get("unfinished")
    head = _head_json(store.path)
    with pytest.raises(ValueError, match="cannot mark unverified coverage complete"):
        store.correct("job", decision["id"], reason="promote", assessment="complete")
    with pytest.raises(ValueError, match="cannot mark unverified coverage complete"):
        _publish_complete(store.path, decision["id"])
    assert _head_json(store.path) == head
    assert store.read("job")["id"] == decision["id"]
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "incomplete"
    assert RunDB(store.path).result("job").exit_code == 2


@VERIFIERS
def test_verified_run_keeps_the_ordinary_complete_correction(tmp_path, rule):
    # Paired allow: the verifier rule is valid and selected; the missing table is the evidence
    # gap an operator may overrule, as before.
    decision, store = _run(tmp_path, rule, _csv(rule, ("worker-1", "call-1")))
    assert decision["validations"] == {rule.artifact: "valid", "table": "missing"}
    assert rule.artifact in decision["selected"]
    assert decision["reason"] == "required_evidence_unverified"
    corrected = store.correct("job", decision["id"], reason="reviewed evidence",
                              assessment="complete")["decision"]
    head = _head_json(store.path)
    assert (head["revision"], head["settlement"]["id"]) == (1, corrected["id"])
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "achieved"
    assert RunDB(store.path).result("job").exit_code == 0


@VERIFIERS
def test_verified_run_direct_complete_publication_is_allowed(tmp_path, rule):
    decision, store = _run(tmp_path, rule, _csv(rule, ("worker-1", "call-1")))
    _publish_complete(store.path, decision["id"])
    head = _head_json(store.path)
    assert (head["revision"], head["objective_outcome"], head["exit_code"]) == (1, "achieved", 0)


@VERIFIERS
def test_incomplete_note_on_an_unverified_run_still_publishes(tmp_path, rule):
    decision, store = _run(tmp_path, rule, None)
    first = store.correct("job", decision["id"], reason="triage note",
                          assessment="incomplete")["decision"]
    second = store.correct("job", first["id"], reason="second note", assessment="incomplete")
    assert not second["conflict"]
    head = _head_json(store.path)
    assert (head["revision"], head["settlement"]["reason"]) == (2, "second note")
    assert (head["objective_outcome"], head["exit_code"]) == ("incomplete", 2)
    # The note does not open a later promotion either.
    with pytest.raises(ValueError, match="cannot mark unverified coverage complete"):
        store.correct("job", second["current"], reason="promote", assessment="complete")


# --- Q3 review B-1 (neon): a correction cannot forge the receipt verdicts -------------------------
# Verifier runs settle with an empty unfinished list, so the receipt check was the only guard and
# it read the head report: an incomplete direct correction that wrote validations/selected as
# valid opened a later complete correction (achieved, exit code 0). publish_correction now keeps
# the parent ledger row's validations and selected, and judges the guarded rules on the first
# settlement as well as on the head and the parent.


def _publish(path, parent, new_id, **fields):
    """A direct correction built from the parent ledger row, written as the ledger writer does."""
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        (body,) = db.execute("SELECT body FROM decisions WHERE id=?", (parent,)).fetchone()
        decision = json.loads(body)
        decision.update(parent=parent, id=new_id, reason="review", **fields)
        db.execute("INSERT INTO decisions VALUES(?,?,?,?)",
                   (new_id, "job", parent, canonical(decision)))
        db.execute("UPDATE runs SET current=? WHERE run='job'", (new_id,))
        publish_correction(db, "job", decision)
    return decision


def _forged_verdicts(decision, rule):
    return dict(
        validations={**decision["validations"], rule.artifact: "valid"},
        selected={**decision["selected"], rule.artifact: "0" * 64},
    )


def _assert_unchanged(store, head, current):
    assert _head_json(store.path) == head
    assert store.read("job")["id"] == current
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "incomplete"
    assert RunDB(store.path).result("job").exit_code == 2


@VERIFIERS
def test_two_step_forged_verdicts_are_refused(tmp_path, rule):
    decision, store = _run(tmp_path, rule, None)
    head = _head_json(store.path)
    forged = _forged_verdicts(decision, rule)
    with pytest.raises(ValueError, match="correction validations differs from its parent"):
        _publish(store.path, decision["id"], "step1", assessment="incomplete",
                 objective_outcome="incomplete", **forged)
    # selected alone is refused as well.
    with pytest.raises(ValueError, match="correction selected differs from its parent"):
        _publish(store.path, decision["id"], "step1", assessment="incomplete",
                 objective_outcome="incomplete", selected=forged["selected"])
    _assert_unchanged(store, head, decision["id"])


@VERIFIERS
def test_three_step_chain_cannot_forge_verdicts_or_promote(tmp_path, rule):
    decision, store = _run(tmp_path, rule, None)
    note = store.correct("job", decision["id"], reason="note 1",
                         assessment="incomplete")["decision"]
    head = _head_json(store.path)
    with pytest.raises(ValueError, match="correction validations differs from its parent"):
        _publish(store.path, note["id"], "step2", assessment="incomplete",
                 objective_outcome="incomplete", **_forged_verdicts(note, rule))
    _assert_unchanged(store, head, note["id"])
    lawful = _publish(store.path, note["id"], "step2", assessment="incomplete",
                      objective_outcome="incomplete")
    head = _head_json(store.path)
    assert head["revision"] == 2
    with pytest.raises(ValueError, match="cannot mark unverified coverage complete"):
        store.correct("job", lawful["id"], reason="promote", assessment="complete")
    with pytest.raises(ValueError, match="cannot mark unverified coverage complete"):
        _publish(store.path, lawful["id"], "step3", assessment="complete",
                 objective_outcome="achieved")
    _assert_unchanged(store, head, lawful["id"])


@VERIFIERS
def test_a_forged_revision_already_in_the_archive_cannot_be_promoted(tmp_path, rule):
    # An archive written before this guard may already hold a forged incomplete revision: its
    # ledger row and head report state the rule as valid. Only the first settlement still says
    # what the settlement found, and the complete correction is judged on it.
    decision, store = _run(tmp_path, rule, None)
    note = store.correct("job", decision["id"], reason="note", assessment="incomplete")["decision"]
    forged = _forged_verdicts(note, rule)
    with closing(sqlite3.connect(store.path)) as db, db:
        body = {**note, **forged}
        db.execute("UPDATE decisions SET body=? WHERE id=?", (canonical(body), note["id"]))
        (revision,) = db.execute("SELECT head FROM archive WHERE run='job'").fetchone()
        doc = _head_json(store.path)
        doc["settlement"].update(forged)
        db.execute("UPDATE public_reports SET json=? WHERE revision=?",
                   (json.dumps(doc), revision))
    head = _head_json(store.path)
    with pytest.raises(ValueError, match="cannot mark unverified coverage complete"):
        store.correct("job", note["id"], reason="promote", assessment="complete")
    with pytest.raises(ValueError, match="cannot mark unverified coverage complete"):
        _publish(store.path, note["id"], "promote", assessment="complete",
                 objective_outcome="achieved")
    _assert_unchanged(store, head, note["id"])


@VERIFIERS
def test_verified_run_promotes_after_incomplete_notes(tmp_path, rule):
    # Paired allow: a verified run may be noted incomplete and then corrected to complete, through
    # the ledger writer and directly, across three revisions.
    decision, store = _run(tmp_path, rule, _csv(rule, ("worker-1", "call-1")))
    first = store.correct("job", decision["id"], reason="note 1", assessment="incomplete")
    second = _publish(store.path, first["current"], "note-2", assessment="incomplete",
                      objective_outcome="incomplete")
    third = store.correct("job", second["id"], reason="promote", assessment="complete")
    assert third["decision"]["validations"] == decision["validations"]
    assert third["decision"]["selected"] == decision["selected"]
    head = _head_json(store.path)
    assert (head["revision"], head["objective_outcome"], head["exit_code"]) == (3, "achieved", 0)
    other = tmp_path / "direct"
    other.mkdir()
    decision, store = _run(other, rule, _csv(rule, ("worker-1", "call-1")))
    note = store.correct("job", decision["id"], reason="note", assessment="incomplete")
    _publish(store.path, note["current"], "promote", assessment="complete",
             objective_outcome="achieved")
    head = _head_json(store.path)
    assert (head["revision"], head["objective_outcome"], head["exit_code"]) == (2, "achieved", 0)


# --- Q3 B-1 re-review B-2 (neon): the parent check compares like with like ----------------------
# publish_correction compared the masked decision with the unmasked ledger row, so a run with an
# artifact named by a sensitive word (its verdicts publish as "[masked]") refused every lawful
# correction. The ledger row is now compared with the unmasked decision.

SENSITIVE = Rule("auth_check", "csv", columns=("id",))


def _run_with(tmp_path, rules, filed, data):
    """A completed run settled under `rules` where the engine files `data` for `filed`."""
    manager = RunManager(
        lambda *_: _VerifierEngine(filed, data), out_dir=tmp_path,
        on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        manager.run(ObjectiveSpec("offline verifier", criteria=Criteria(rules)), run_id="job")
    finally:
        manager.shutdown()
    store = SettlementStore(tmp_path / "job" / NAME)
    return store.read("job"), store


def test_sensitive_artifact_name_is_masked_in_the_report_but_not_in_the_ledger(tmp_path):
    decision, store = _run_with(tmp_path, (SENSITIVE,), SENSITIVE, None)
    assert decision["validations"] == {"auth_check": "missing"}
    assert _head_json(store.path)["settlement"]["validations"] == {"auth_check": "[masked]"}


@pytest.mark.parametrize("assessment,outcome", [
    ("incomplete", "incomplete"), ("complete", "achieved"),
])
def test_lawful_corrections_of_a_sensitive_artifact_run_publish(tmp_path, assessment, outcome):
    decision, store = _run_with(tmp_path, (SENSITIVE,), SENSITIVE, None)
    first = store.correct("job", decision["id"], reason="first", assessment="incomplete")
    second = store.correct("job", first["current"], reason="second", assessment=assessment)
    assert not second["conflict"]
    head = _head_json(store.path)
    assert (head["revision"], head["objective_outcome"]) == (2, outcome)
    assert RunDB(store.path).outcome("job")["objective_outcome"] == outcome


def test_verified_sensitive_artifact_run_can_be_demoted_and_promoted(tmp_path):
    decision, store = _run_with(tmp_path, (SENSITIVE,), SENSITIVE, _csv(SENSITIVE, ("1",)))
    assert (decision["validations"], decision["objective_outcome"]) == (
        {"auth_check": "valid"}, "achieved",
    )
    down = store.correct("job", decision["id"], reason="demote", assessment="incomplete")
    up = store.correct("job", down["current"], reason="promote", assessment="complete")
    head = _head_json(store.path)
    assert (head["revision"], head["objective_outcome"], head["exit_code"]) == (2, "achieved", 0)
    assert up["decision"]["selected"] == decision["selected"]


@pytest.mark.parametrize("data", [None, "valid"], ids=["xss-unverified", "xss-verified"])
def test_verifier_run_with_a_sensitive_artifact_keeps_the_lawful_path(tmp_path, data):
    receipt = _csv(XSS, ("worker-1", "call-1")) if data else None
    decision, store = _run_with(tmp_path, (XSS, SENSITIVE), XSS, receipt)
    note = store.correct("job", decision["id"], reason="note", assessment="incomplete")
    assert not note["conflict"]
    if data:
        store.correct("job", note["current"], reason="promote", assessment="complete")
        assert _head_json(store.path)["objective_outcome"] == "achieved"
    else:
        with pytest.raises(ValueError, match="cannot mark unverified coverage complete"):
            store.correct("job", note["current"], reason="promote", assessment="complete")


@pytest.mark.parametrize("forged", [
    {"validations": {"auth_check": "missing", XSS_EXECUTION_ARTIFACT: "valid"}},
    {"validations": {"auth_check": "valid", XSS_EXECUTION_ARTIFACT: "missing"}},
    {"selected": {"auth_check": "0" * 64}},
    # The published, masked form is not the ledger form either: masking is no way around.
    {"validations": {"auth_check": "[masked]", XSS_EXECUTION_ARTIFACT: "missing"}},
], ids=["verifier-valid", "sensitive-valid", "sensitive-selected", "masked-literal"])
def test_forged_verdicts_are_still_refused_on_a_sensitive_artifact_run(tmp_path, forged):
    decision, store = _run_with(tmp_path, (XSS, SENSITIVE), XSS, None)
    assert decision["validations"] == {"auth_check": "missing", XSS_EXECUTION_ARTIFACT: "missing"}
    head = _head_json(store.path)
    field = next(iter(forged))
    with pytest.raises(ValueError, match=f"correction {field} differs from its parent"):
        _publish(store.path, decision["id"], "forged", assessment="incomplete",
                 objective_outcome="incomplete", **forged)
    _assert_unchanged(store, head, decision["id"])
