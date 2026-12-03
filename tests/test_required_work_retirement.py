"""required_work is closed on operator inputs; file-download gaps settle under their own reason.

Contracts (defect register, 12월 3일 required_work 항목, decisions 1, 4 and 5):
- experiment JSON, UI job writes and HTTP run start reject the key with one message that names
  criteria; programmatic ObjectiveSpec(required_work=...) still works.
- a file-download goal with incomplete work settles as file_download_unfinished, a correction
  cannot mark it complete, and required_work_unfinished stays for real required_work.
Offline only: no model, network, target or experiment run.
"""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

from base_harness.app import _write_engine_reports
from base_harness.engine import ExplorationEngine, RunManager
from base_harness.errors import ConfigError
from base_harness.run_db import NAME, RunDB, publish_correction
from base_harness.run_plan import load_experiment
from base_harness.server.api import _HttpApiError, _parse_start_run
from base_harness.settlement import (
    FILE_DOWNLOAD_VERIFICATION_ARTIFACT,
    FILE_DOWNLOAD_VERIFICATION_COLUMNS,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    digest,
)
from base_harness.types import (
    REQUIRED_WORK_UNSUPPORTED,
    PlannerAction,
    PlannerDecision,
    StopReason,
)
from base_harness.ui_jobs import UiJobApiError, list_jobs, load_job, public_job_summary, save_job

BASE = {
    "schema_version": "experiment-1",
    "name": "job",
    "objective": "Inspect {base_url}",
    "target": {"base_url": "http://127.0.0.1:8080/", "allowed_hosts": ["127.0.0.1:8080"]},
}


def _write(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


# ------------------------------------------------------------------ X1: operator inputs
@pytest.mark.parametrize("value", [{}, {"report": ["report"]}])
def test_experiment_json_rejects_required_work_with_criteria_hint(tmp_path, value):
    source = _write(tmp_path / "job.json", {**BASE, "required_work": value})
    with pytest.raises(ConfigError) as exc:
        load_experiment(source)
    message = str(exc.value)
    assert "$.required_work" in message
    assert REQUIRED_WORK_UNSUPPORTED in message and "criteria" in message


def test_experiment_json_without_required_work_loads_and_round_trips(tmp_path):
    cfg = load_experiment(_write(tmp_path / "job.json", BASE))
    exported = cfg.to_dict()
    assert "required_work" not in exported
    assert not hasattr(cfg, "required_work")
    # The effective config a run writes is accepted again as input (rerun / UI clone).
    keep = {k: exported[k] for k in ("schema_version", "name", "objective", "target", "budgets",
                                     "loop", "timeouts")}
    again = load_experiment(_write(tmp_path / "again.json", keep))
    assert again.objective == cfg.objective and again.constraints == cfg.constraints


@pytest.mark.parametrize("value", [{}, {"report": ["report"]}])
def test_ui_job_write_rejects_required_work_and_writes_nothing(tmp_path, value):
    experiments, providers = tmp_path / "experiments", tmp_path / "providers"
    providers.mkdir()
    payload = {key: BASE[key] for key in ("name", "objective", "target")}
    with pytest.raises(UiJobApiError) as exc:
        save_job(experiments, providers, "job", {**payload, "required_work": value},
                 create_only=True)
    assert (exc.value.status, exc.value.code) == (400, "invalid_job_config")
    assert exc.value.message == REQUIRED_WORK_UNSUPPORTED
    assert not (experiments / "job.json").exists()
    # Allowed counterpart: the same payload without the key is written and listed.
    summary = save_job(experiments, providers, "job", payload, create_only=True)
    assert "required_work" not in summary
    assert [item["job_id"] for item in list_jobs(experiments)] == ["job"]


def test_legacy_job_file_with_required_work_is_not_listed_and_cannot_load(tmp_path):
    experiments = tmp_path / "experiments"
    experiments.mkdir()
    _write(experiments / "legacy.json", {**BASE, "name": "legacy", "required_work": {}})
    _write(experiments / "plain.json", {**BASE, "name": "plain"})
    assert [item["job_id"] for item in list_jobs(experiments)] == ["plain"]
    with pytest.raises(UiJobApiError) as exc:
        load_job(experiments, "legacy")
    assert (exc.value.status, exc.value.code) == (422, "invalid_job_config")
    summary = public_job_summary("plain", load_job(experiments, "plain"))
    assert "required_work" not in summary


@pytest.mark.parametrize("nested", [False, True], ids=["top", "spec"])
@pytest.mark.parametrize("value", [{}, {"report": ["report"]}])
def test_http_run_start_rejects_required_work(nested, value):
    body = {"objective": "check", "required_work": value}
    with pytest.raises(_HttpApiError) as exc:
        _parse_start_run({"spec": body} if nested else body)
    assert (exc.value.status, exc.value.code) == (400, "unknown_field")
    assert exc.value.message == REQUIRED_WORK_UNSUPPORTED


def test_http_run_start_without_required_work_is_unchanged():
    spec, run_id, background = _parse_start_run({"spec": {"objective": " check "}})
    assert (spec.objective, run_id, background) == ("check", None, True)
    assert spec.required_work == {}
    # Unrelated unknown keys keep the generic error.
    with pytest.raises(_HttpApiError) as exc:
        _parse_start_run({"objective": "check", "other": 1})
    assert exc.value.code == "unknown_field" and "other" in exc.value.message


# -------------------------------------------------- X2: file-download settlement reason
VERIFIER = Rule(
    FILE_DOWNLOAD_VERIFICATION_ARTIFACT, "csv", allow_empty=False,
    columns=FILE_DOWNLOAD_VERIFICATION_COLUMNS, producer="file_download_verifier",
)
TABLE = Rule("table", "csv", allow_empty=True, columns=("name",))
CSV = b"name\nAda\n"


def _store(tmp_path, criteria):
    store = SettlementStore(tmp_path / NAME)
    RunDB(store.path).initialize("job")
    store.start("job", criteria)
    store.receive("job", "table", origin="job", attempt="w", sha256=digest(CSV),
                  completed=True, data=CSV)
    return store


def test_settle_names_each_unfinished_kind_in_precedence_order(tmp_path):
    store = _store(tmp_path, Criteria((TABLE,)))
    decision = store.settle("job", "completed", "planner_completed",
                            file_download_unfinished=("d1",), coverage_unfinished=("c1",))
    assert decision["validations"]["table"] == "valid"
    assert (decision["assessment"], decision["reason"]) == ("incomplete",
                                                            "file_download_unfinished")
    assert decision["objective_outcome"] == "incomplete"
    assert decision["unfinished"] == ["c1", "d1"]
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("job", decision["id"], reason="review", assessment="complete")


@pytest.mark.parametrize("kwargs,reason", [
    ({"unfinished": ("w",), "file_download_unfinished": ("d",)}, "required_work_unfinished"),
    ({"unfinished": ("w",)}, "required_work_unfinished"),
    ({"coverage_unfinished": ("c",)}, "coverage_unfinished"),
    ({}, "verified"),
])
def test_required_work_and_coverage_reasons_are_unchanged(tmp_path, kwargs, reason):
    store = _store(tmp_path, Criteria((TABLE,)))
    decision = store.settle("job", "completed", "planner_completed", **kwargs)
    assert decision["reason"] == reason
    assert decision["objective_outcome"] == ("achieved" if not kwargs else "incomplete")


def _download_run(tmp_path, spec_kwargs):
    """Engine + manager run whose only worker stops at max_steps (incomplete work)."""
    planner = FakePlanner([
        _continue(_task("fetch")),
        PlannerDecision(2, PlannerAction.COMPLETE, "stop"),
    ])

    class Stopped(FakeWorker):
        def execute_intent(self, intent, **kwargs):
            artifact = super().execute_intent(intent, **kwargs)
            return replace(
                artifact,
                result=replace(artifact.result, stop_reason=StopReason.MAX_STEPS),
                summary=replace(artifact.summary, stop_reason=StopReason.MAX_STEPS),
            )

    from base_harness.types import ObjectiveSpec

    manager = RunManager(
        ExplorationEngine(planner, Stopped()), out_dir=tmp_path,
        on_run_complete=lambda r, p: (_write_engine_reports(r, p), ""),
    )
    try:
        result = manager.run(ObjectiveSpec("offline download", **spec_kwargs), run_id="job")
    finally:
        manager.shutdown()
    return result, SettlementStore(tmp_path / "job" / NAME)


def _head_json(path):
    with closing(sqlite3.connect(path)) as db:
        return json.loads(db.execute(
            "SELECT json FROM public_reports JOIN archive ON revision=head WHERE run='job'"
        ).fetchone()[0])


def _direct_complete(path, parent):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        publish_correction(db, "job", {
            "parent": parent, "id": "forged", "reason": "review", "status": "completed",
            "stop_reason": "planner_completed", "assessment": "complete",
            "objective_outcome": "achieved",
        })


def test_file_download_goal_incomplete_work_settles_under_new_reason(tmp_path):
    result, store = _download_run(tmp_path, {"criteria": Criteria((VERIFIER,))})
    decision = result.settlement
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [
        ("fetch", "worker_stopped")
    ]
    assert decision["reason"] == "file_download_unfinished"
    assert list(decision["unfinished"]) == ["fetch"]
    assert (decision["assessment"], decision["objective_outcome"]) == ("incomplete", "incomplete")
    assert result.exit_code == 2
    # The published report carries the same decision; reading it back is unchanged.
    stored = json.loads(json.dumps(decision))
    assert _head_json(store.path)["settlement"] == stored
    assert RunDB(store.path).outcome("job") == stored
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("job", decision["id"], reason="review", assessment="complete")
    # The report-side defence alone (no incomplete_work item says required_work_unfinished)
    # also refuses; before this change it compared only incomplete_work reasons.
    before = _head_json(store.path)
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        _direct_complete(store.path, decision["id"])
    assert _head_json(store.path) == before
    assert store.read("job")["id"] == decision["id"]


def test_legacy_file_download_record_with_old_reason_still_reads_and_resists_correction(
    tmp_path,
):
    result, store = _download_run(tmp_path, {"criteria": Criteria((VERIFIER,))})
    # Rewrite the published head as a run settled before file_download_unfinished existed.
    with closing(sqlite3.connect(store.path)) as db, db:
        (revision,) = db.execute("SELECT head FROM archive WHERE run='job'").fetchone()
        doc = _head_json(store.path)
        doc["settlement"]["reason"] = "required_work_unfinished"
        db.execute("UPDATE public_reports SET json=? WHERE revision=?",
                   (json.dumps(doc), revision))
    assert _head_json(store.path)["settlement"]["reason"] == "required_work_unfinished"
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        _direct_complete(store.path, result.settlement["id"])


def test_real_required_work_keeps_old_reason_and_programmatic_spec(tmp_path):
    result, store = _download_run(tmp_path, {
        "criteria": Criteria((VERIFIER,)), "required_work": {"delivery": ("other",)},
    })
    assert result.settlement["reason"] == "required_work_unfinished"
    assert list(result.settlement["unfinished"]) == ["delivery", "fetch"]
    assert result.objective.required_work == {"delivery": ("other",)}
    assert ("delivery", "required_work_unfinished") in {
        (w.intent_id, w.reason) for w in result.state.incomplete_work
    }


def test_non_download_goal_does_not_use_new_reason(tmp_path):
    result, _ = _download_run(tmp_path, {"criteria": Criteria((TABLE,))})
    assert result.settlement["reason"] != "file_download_unfinished"
    assert "unfinished" not in result.settlement or not result.settlement["unfinished"]


# ------------------------------------- X3: correction chain keeps unfinished work incomplete
# B-1 of the 83a4985 uncommitted-change review: the report-side defence compared only the
# settlement reason, so one lawful incomplete note (which replaces the reason) or a direct
# incomplete correction without the unfinished list let a later complete correction through.
# publish_correction now applies SettlementStore.correct's rule: a parent with unfinished work
# is never corrected to complete, and a correction may not drop the parent's unfinished list.


def _publish(path, parent, **fields):
    """Publish a correction directly, built from the parent's ledger body without its unfinished
    list unless one is given; the ledger row is written as the real writer does, so a refusal
    rolls both back."""
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        (body,) = db.execute("SELECT body FROM decisions WHERE id=?", (parent,)).fetchone()
        decision = json.loads(body)
        decision.pop("unfinished", None)
        decision.update(parent=parent, id=f"forged-{parent}", reason="review",
                        assessment="complete", objective_outcome="achieved")
        decision.update(fields)
        db.execute("INSERT INTO decisions VALUES(?,?,?,?)",
                   (decision["id"], "job", parent, canonical(decision)))
        db.execute("UPDATE runs SET current=? WHERE run='job'", (decision["id"],))
        publish_correction(db, "job", decision)
    return decision


def _rewrite_head_settlement(path, **fields):
    with closing(sqlite3.connect(path)) as db, db:
        (revision,) = db.execute("SELECT head FROM archive WHERE run='job'").fetchone()
        doc = _head_json(path)
        for key, value in fields.items():
            if value is None:
                doc["settlement"].pop(key, None)
            else:
                doc["settlement"][key] = value
        db.execute("UPDATE public_reports SET json=? WHERE revision=?",
                   (json.dumps(doc), revision))


def _assert_still_incomplete(store, head):
    assert _head_json(store.path) == head
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "incomplete"
    assert RunDB(store.path).result("job").completed is False


@pytest.mark.parametrize("legacy_reason", [None, "required_work_unfinished"])
def test_complete_correction_is_refused_after_a_lawful_incomplete_note(tmp_path, legacy_reason):
    result, store = _download_run(tmp_path, {"criteria": Criteria((VERIFIER,))})
    if legacy_reason:  # a file-download run settled before file_download_unfinished existed
        _rewrite_head_settlement(store.path, reason=legacy_reason)
    note = store.correct("job", result.settlement["id"], reason="triage note",
                         assessment="incomplete")["decision"]
    head = _head_json(store.path)
    assert (head["revision"], head["settlement"]["reason"]) == (1, "triage note")
    assert head["settlement"]["unfinished"] == ["fetch"]
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        store.correct("job", note["id"], reason="promote", assessment="complete")
    # Report-side defence alone, on the note revision: copying the note (unfinished kept) ...
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        _publish(store.path, note["id"], unfinished=list(note["unfinished"]))
    # ... or omitting the unfinished list.
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        _publish(store.path, note["id"])
    _assert_still_incomplete(store, head)
    assert store.read("job")["id"] == note["id"]


def test_direct_two_step_correction_cannot_drop_unfinished_then_complete(tmp_path):
    result, store = _download_run(tmp_path, {"criteria": Criteria((VERIFIER,))})
    rev0 = _head_json(store.path)
    # Step 1 without the unfinished list is refused outright, so step 2 has nothing to exploit.
    with pytest.raises(ValueError, match="cannot drop unfinished mandatory work"):
        _publish(store.path, result.settlement["id"], id="note", reason="triage note",
                 assessment="incomplete", objective_outcome="incomplete")
    _assert_still_incomplete(store, rev0)
    # The same step 1 that keeps the list is a lawful note (paired allow case) ...
    _publish(store.path, result.settlement["id"], id="note", reason="triage note",
             assessment="incomplete", objective_outcome="incomplete", unfinished=["fetch"])
    rev1 = _head_json(store.path)
    assert (rev1["revision"], rev1["settlement"]["unfinished"]) == (1, ["fetch"])
    # ... and step 2 to complete is refused with or without the list.
    for fields in ({}, {"unfinished": ["fetch"]}):
        with pytest.raises(ValueError, match="unfinished mandatory work"):
            _publish(store.path, "note", **fields)
    _assert_still_incomplete(store, rev1)


@pytest.mark.parametrize("reason,unfinished", [
    ("coverage_unfinished", ["fetch"]),   # current records carry the list
    ("coverage_unfinished", None),        # reason-only record
    ("required_work_unfinished", None),   # legacy record without the list
])
def test_coverage_and_reason_only_records_resist_complete_correction(
    tmp_path, reason, unfinished,
):
    result, store = _download_run(tmp_path, {"criteria": Criteria((VERIFIER,))})
    _rewrite_head_settlement(store.path, reason=reason, unfinished=unfinished)
    before = _head_json(store.path)
    with pytest.raises(ValueError, match="unfinished mandatory work"):
        _publish(store.path, result.settlement["id"])
    _assert_still_incomplete(store, before)


def test_lawful_corrections_still_publish(tmp_path):
    # A run without unfinished work can be corrected to complete.
    result, store = _download_run(tmp_path, {"criteria": Criteria((TABLE,))})
    assert not result.settlement.get("unfinished")
    assert result.settlement["objective_outcome"] == "incomplete"
    decision = store.correct("job", result.settlement["id"], reason="reviewed evidence",
                             assessment="complete")["decision"]
    head = _head_json(store.path)
    assert (head["revision"], head["settlement"]["id"]) == (1, decision["id"])
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "achieved"
    assert RunDB(store.path).result("job").completed is True
    # An incomplete note on unfinished work publishes and keeps the list for the next revision.
    other = tmp_path / "other"
    other.mkdir()
    result, store = _download_run(other, {"criteria": Criteria((VERIFIER,))})
    first = store.correct("job", result.settlement["id"], reason="note 1",
                          assessment="incomplete")["decision"]
    second = store.correct("job", first["id"], reason="note 2", assessment="incomplete")
    assert not second["conflict"]
    head = _head_json(store.path)
    assert (head["revision"], head["settlement"]["reason"]) == (2, "note 2")
    assert head["settlement"]["unfinished"] == ["fetch"]
    assert RunDB(store.path).outcome("job")["objective_outcome"] == "incomplete"


# ------------------------------- B-B1: a correction's outcome follows its status and assessment
# Review "커버리지 1b 구현과 정정 방어선 검토 (carbon)" B-B1: the complete-only guards above read
# the assessment, while the report copies objective_outcome, completed and exit_code from the
# decision's objective_outcome. A direct decision assessed incomplete but stating achieved
# published an unfinished run as achieved with exit code 0. publish_correction now requires the
# outcome settle derives (settlement.settled_objective_outcome) and the parent's status and stop
# reason, which SettlementStore.correct always copies.


@pytest.mark.parametrize("criteria,unfinished", [
    (Criteria((VERIFIER,)), ["fetch"]),   # unfinished work: the complete-only guards apply
    (Criteria((TABLE,)), None),            # nothing unfinished: no other guard applies
], ids=["unfinished", "no-unfinished"])
@pytest.mark.parametrize("outcome", ["achieved", "failed", "cancelled"])
def test_split_correction_outcome_is_refused(tmp_path, criteria, unfinished, outcome):
    result, store = _download_run(tmp_path, {"criteria": criteria})
    parent = result.settlement["id"]
    assert result.settlement["objective_outcome"] == "incomplete"
    assert list(result.settlement.get("unfinished") or []) == (unfinished or [])
    before = _head_json(store.path)
    fields = {"assessment": "incomplete", "objective_outcome": outcome}
    if unfinished:
        fields["unfinished"] = unfinished
    with pytest.raises(ValueError, match="objective_outcome does not match"):
        _publish(store.path, parent, **fields)
    _assert_still_incomplete(store, before)
    assert RunDB(store.path).result("job").exit_code == 2
    assert store.read("job")["id"] == parent
    # Paired allow case: the same direct correction with the outcome settle derives publishes.
    fields["objective_outcome"] = "incomplete"
    _publish(store.path, parent, **fields)
    head = _head_json(store.path)
    assert (head["revision"], head["objective_outcome"], head["exit_code"]) == (
        1, "incomplete", 2,
    )


@pytest.mark.parametrize("fields,message", [
    ({"status": "failed", "objective_outcome": "failed"}, "status differs"),
    ({"stop_reason": "planner_round_budget", "objective_outcome": "incomplete"},
     "stop_reason differs"),
])
def test_correction_cannot_change_the_parent_status_or_stop_reason(tmp_path, fields, message):
    result, store = _download_run(tmp_path, {"criteria": Criteria((TABLE,))})
    before = _head_json(store.path)
    with pytest.raises(ValueError, match=message):
        _publish(store.path, result.settlement["id"], assessment="incomplete", **fields)
    _assert_still_incomplete(store, before)
    assert store.read("job")["id"] == result.settlement["id"]


@pytest.mark.parametrize("assessment,outcome,code", [
    ("complete", "achieved", 0), ("incomplete", "incomplete", 2),
])
def test_every_correct_decision_passes_the_outcome_check(tmp_path, assessment, outcome, code):
    result, store = _download_run(tmp_path, {"criteria": Criteria((TABLE,))})
    first = store.correct("job", result.settlement["id"], reason="first",
                          assessment=assessment)["decision"]
    second = store.correct("job", first["id"], reason="second", assessment=assessment)
    assert not second["conflict"]
    head = _head_json(store.path)
    assert (head["revision"], head["objective_outcome"], head["exit_code"]) == (2, outcome, code)
    assert head["settlement"]["objective_outcome"] == outcome
    assert RunDB(store.path).result("job").exit_code == code
