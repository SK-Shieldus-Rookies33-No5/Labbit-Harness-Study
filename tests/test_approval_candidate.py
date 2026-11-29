import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from base_harness import approval_candidate_store
from base_harness.approval_candidate import (
    ApprovalCandidateError,
    ApprovalCandidateTrafficRow,
    ApprovalPublicationCandidate,
    validate_approval_publication_candidate,
)
from base_harness.approval_candidate_store import (
    ApprovalCandidatePreparation,
    prepare_initial_approval_candidate,
    record_initial_approval_candidate_failure,
    restore_initial_approval_candidate,
    store_initial_approval_candidate,
)
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.run_db import MAX_EVENT, MAX_REPORT

_RUN = "fixed-run"
_VERSION = "approval-workflow-v1"
_UTC = "2026-11-27T00:00:00Z"
_PROJECTION = "publication_projection_mismatch"
_METADATA = "publication_metadata_invalid"
_MARKDOWN = "publication_markdown_invalid"


def _raw(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _inline(identifier, worker, data):
    return {"id": identifier, "worker_run_id": worker, "data": data, "sha256": _sha(_raw(data))}


def _fixture(*, corrected=False, empty_supply=False, cutoff=3):
    objective = {"goal": "local fixture", "required_work": {}}
    criteria = _raw(objective)
    criteria_hash = _sha(criteria)
    first_id = _sha(_raw([
        _VERSION, "initial", _RUN, criteria_hash, cutoff, "completed", "planner_completed", None,
    ]))
    revision = int(corrected)
    decision = {
        "id": first_id, "parent": "", "run": _RUN, "version": _VERSION,
        "criteria_hash": criteria_hash, "cutoff": cutoff, "status": "completed",
        "stop_reason": "planner_completed", "deadline_phase": None, "assessment": "complete",
        "objective_outcome": "achieved", "reason": "verified", "reasons": [],
        "work_items": [], "unfinished": [],
    }
    if corrected:
        request = "01" * 16
        decision.update(
            id=_sha(_raw([_VERSION, "correction", _RUN, first_id, request])),
            parent=first_id, assessment="incomplete", objective_outcome="incomplete",
            correction={
                "kind": "operator_downgrade", "request_id": request, "note_sha256": "a" * 64,
            },
        )
    record = b'{ "response": {"status": 200}, "request": {"method": "GET"} }'
    supply = {
        "traffic": {"status": "complete", "items": [{
            "id": "tx-1", "worker_run_id": "worker-1", "sha256": _sha(_raw(json.loads(record))),
        }]},
        "snapshot": {"status": "partial", "items": [_inline("snapshot-1", None, {
            "snapshot_id": "snapshot-1", "run_id": _RUN, "worker_run_id": None,
        })]},
        "worker_summary": {"status": "complete", "items": [_inline("worker-1", "worker-1", {
            "worker_run_id": "worker-1", "count": 1,
        })]},
    }
    rows = (ApprovalCandidateTrafficRow(
        run_id=_RUN, transaction_id="tx-1", worker_run_id="worker-1", created_at=_UTC,
        record_json=record, method="GET", status_code=200,
    ),)
    if empty_supply:
        supply = {
            kind: {"status": "complete" if kind == "traffic" else "unavailable", "items": []}
            for kind in supply
        }
        rows = ()
    document = {
        "schema_version": "base-harness-approval-workflow-rev-1", "revision": revision,
        "run_id": _RUN, "generated_at": _UTC, "settlement": decision, "objective": objective,
        "work_records": {}, "work_record_refs": {}, "reviewed_evidence_supply": supply,
    }
    lines = [
        "# 고정 보고서", f"- **목표 결과:** `{decision['objective_outcome']}`",
        f"- **판정:** `{decision['id']}` · `{decision['assessment']}` · verified", "## 공개 근거",
    ]
    if corrected:
        lines.extend(["## 운영자 정정 · 1", f"operator_downgrade `{'a' * 64}`"])
    markdown = ("\r\n".join(lines) + "\r\n").encode()
    json_blob = json.dumps(document, ensure_ascii=False, indent=2).encode() + b"\r\n"
    meta = _raw({
        "run_id": _RUN, "revision": revision, "created_at": _UTC, "decision_id": decision["id"],
        "json_sha256": _sha(json_blob), "markdown_sha256": _sha(markdown),
    })
    return ApprovalPublicationCandidate(
        run=_RUN, revision=revision, previous_revision=0 if corrected else None,
        parent_id=decision["parent"], decision_id=decision["id"], criteria=criteria,
        criteria_hash=criteria_hash, cutoff=cutoff, frozen_supply=_raw(supply), traffic_rows=rows,
        decision_body=_raw(decision), metadata=meta, json_blob=json_blob, markdown_blob=markdown,
    )


def _rewrite(candidate, *, document=None, markdown=None, **changes):
    meta = json.loads(candidate.metadata)
    if document is not None:
        changes["json_blob"] = _raw(document)
        meta["json_sha256"] = _sha(changes["json_blob"])
    if markdown is not None:
        changes["markdown_blob"] = markdown
        meta["markdown_sha256"] = _sha(markdown)
    return replace(candidate, metadata=_raw(meta), **changes)


@pytest.mark.parametrize(("corrected", "empty_supply"), [
    (False, False), (True, False), (False, True),
])
def test_fixed_publication_candidate_validates_without_sqlite(corrected, empty_supply, monkeypatch):
    candidate = _fixture(corrected=corrected, empty_supply=empty_supply)
    before = (
        candidate.json_blob, candidate.markdown_blob, candidate.metadata, candidate.traffic_rows,
    )

    def unexpected_connection(*args, **kwargs):
        raise AssertionError("candidate validation opened SQLite")

    monkeypatch.setattr(sqlite3, "connect", unexpected_connection)
    assert validate_approval_publication_candidate(candidate) is None
    assert (
        candidate.json_blob, candidate.markdown_blob, candidate.metadata, candidate.traffic_rows,
    ) == before


@pytest.mark.parametrize(("damage", "code"), [
    ("missing", _PROJECTION), ("first_number", _PROJECTION), ("negative_number", _PROJECTION),
    ("next_number", _PROJECTION), ("revision_priority", "publication_revision_limit"),
    ("json_size", "publication_report_too_large"),
    ("markdown_size", "publication_report_too_large"),
    ("metadata_size", _METADATA), ("metadata_json", _METADATA), ("timestamp", _METADATA),
    ("json_hash", _METADATA), ("markdown_hash", _METADATA), ("candidate_id", _METADATA),
    ("criteria", _PROJECTION), ("cutoff", _PROJECTION), ("parent", _PROJECTION),
    ("decision_encoding", _PROJECTION), ("decision_both", _PROJECTION),
    ("work_record", _PROJECTION),
    ("frozen_supply", _PROJECTION), ("supply_both_hash", _PROJECTION),
    ("supply_both_owner", _PROJECTION), ("rows_missing", _PROJECTION),
    ("row_bytes", _PROJECTION), ("row_owner", _PROJECTION), ("rows_duplicate", _PROJECTION),
    ("metadata_priority", _METADATA), ("projection_priority", _PROJECTION),
    ("markdown_rehashed", _MARKDOWN),
])
def test_candidate_projection_rejects_damage_without_writes(tmp_path, monkeypatch, damage, code):
    original = _fixture(corrected=damage in ("next_number", "parent"))
    candidate = _damage(original, damage)
    # Two independent local stores stand in for the caller's private and public databases.
    for name in ("private.sqlite3", "public.sqlite3"):
        with closing(sqlite3.connect(tmp_path / name)) as db, db:
            db.execute("CREATE TABLE records(value BLOB)")
            db.execute("INSERT INTO records VALUES (?)", (original.json_blob,))
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}

    def unexpected_connection(*args, **kwargs):
        raise AssertionError("candidate validation opened SQLite")

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", unexpected_connection)
        with pytest.raises(ApprovalCandidateError) as caught:
            validate_approval_publication_candidate(candidate)
    assert caught.value.code == code
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


def _damage(candidate, case):
    document = json.loads(candidate.json_blob)
    supply = document["reviewed_evidence_supply"]
    row = candidate.traffic_rows[0]
    if case == "missing":
        return None
    if case in ("first_number", "negative_number", "next_number"):
        return replace(candidate, revision={"first_number": 1, "negative_number": -1,
                                            "next_number": 2}[case])
    if case in ("revision_priority", "json_size", "markdown_size"):
        oversized = b"x" * (MAX_REPORT + 1)
        if case == "revision_priority":
            return replace(candidate, revision=10000, json_blob=oversized)
        return replace(candidate, metadata=b"invalid", **{f"{case[:-5]}_blob": oversized})
    if case in ("metadata_size", "metadata_json"):
        raw = b" " * (MAX_EVENT + 1) if case == "metadata_size" else b"{}"
        return replace(candidate, metadata=raw)
    if case == "timestamp":
        document["generated_at"] = "other"
        return _rewrite(candidate, document=document)
    if case in ("json_hash", "markdown_hash"):
        field = case.replace("_hash", "_blob")
        return replace(candidate, **{field: getattr(candidate, field) + b" "})
    if case == "candidate_id":
        return replace(candidate, decision_id="c" * 64)
    if case == "criteria":
        return replace(candidate, criteria=b"{}")
    if case in ("cutoff", "parent", "decision_encoding"):
        change = {"cutoff": {"cutoff": 4}, "parent": {"parent_id": "b" * 64},
                  "decision_encoding": {"decision_body": candidate.decision_body + b" "}}
        return replace(candidate, **change[case])
    if case == "decision_both":
        document["settlement"]["cutoff"] = 4
        return _rewrite(candidate, document=document, decision_body=_raw(document["settlement"]))
    if case == "work_record":
        document["work_records"]["foreign"] = {}
        return _rewrite(candidate, document=document)
    if case == "frozen_supply":
        supply["snapshot"]["status"] = "complete"
        return _rewrite(candidate, document=document)
    if case in ("supply_both_hash", "supply_both_owner"):
        snapshot = supply["snapshot"]["items"][0]
        if case == "supply_both_owner":
            snapshot["data"]["run_id"] = "foreign"
            snapshot["sha256"] = _sha(_raw(snapshot["data"]))
        else:
            snapshot["data"]["count"] = 1
        return _rewrite(candidate, document=document, frozen_supply=_raw(supply))
    if case == "rows_duplicate":
        supply["traffic"]["items"].append(supply["traffic"]["items"][0] | {"id": "tx-2"})
        return _rewrite(candidate, document=document, frozen_supply=_raw(supply),
                        traffic_rows=(row, row))
    if case in ("rows_missing", "row_bytes", "row_owner"):
        rows = {
            "rows_missing": (), "row_bytes": (replace(row, record_json=b"{}"),),
            "row_owner": (replace(row, run_id="foreign"),),
        }
        return replace(candidate, traffic_rows=rows[case])
    markdown = candidate.markdown_blob.replace(b"achieved", b"failed")
    if case == "metadata_priority":
        return replace(candidate, markdown_blob=markdown, cutoff=4)
    return _rewrite(candidate, markdown=markdown, cutoff=4 if case == "projection_priority" else 3)


def _preparation(candidate, registration_event, generation):
    return ApprovalCandidatePreparation(
        run=candidate.run, registration_event_id=registration_event,
        registration_generation=generation, event_id="fixed-final-review",
        state_version=5, input_sha256=_sha(b"fixed review input"), renderer_version="test-renderer",
        cutoff=candidate.cutoff, frozen_supply=candidate.frozen_supply,
        traffic_rows=candidate.traffic_rows,
    )


def _private_layout(root, candidate, *, registered=True):
    private_dir, public_dir = root / "private", root / "public"
    private_dir.mkdir(mode=0o700)
    public_dir.mkdir()
    path = public_dir / "run.sqlite3"
    store = ApprovalInitializationStore(private_dir, public_dir)
    args = {
        "run": candidate.run, "operation_key": "register", "public_path": path,
        "private_criteria": {"goal": "fixed private criteria"},
        "policy_snapshot": {"version": "fixed policy"},
        "public_objective": json.loads(candidate.criteria),
    }
    result = store.acquire(**args)
    if registered:
        assert store._initialize_public(**args).state == "resume_validation_required"
        result = store.complete_registration(**args)
        assert result.state == "registered"
    preparation = _preparation(candidate, result.event_id, result.generation)
    return store, preparation, private_dir / "approval-workflow.sqlite3", public_dir


def _entries(directory):
    return {path.name: path.read_bytes() for path in directory.iterdir()}


def test_candidate_store_replays_and_restores_fixed_bytes(tmp_path):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(public_dir)
    with (
        closing(sqlite3.connect(private_path)) as db,
        pytest.raises(ValueError, match="active private transaction"),
    ):
        store_initial_approval_candidate(db, preparation, candidate)
    with store._transaction() as db:
        assert restore_initial_approval_candidate(db, _RUN) is None
        held = store_initial_approval_candidate(db, preparation, candidate)
        assert held.preparation_id == _sha(_raw([
            _VERSION, "candidate-prepare", _RUN, candidate.criteria_hash, preparation.cutoff,
            preparation.state_version, preparation.event_id, preparation.input_sha256,
            preparation.renderer_version,
        ]))
        assert store_initial_approval_candidate(db, preparation, candidate) == held
        with closing(sqlite3.connect(private_path)) as concurrent:
            assert concurrent.execute("SELECT count(*) FROM approval_candidates").fetchone() == (0,)
    with store._transaction() as db:
        assert store_initial_approval_candidate(db, preparation, candidate) == held
        assert db.execute("SELECT count(*) FROM approval_candidates").fetchone() == (1,)
        assert db.execute("SELECT state FROM approval_runs").fetchone() == ("registered",)
        assert db.execute("SELECT * FROM approval_audit").fetchall() == []
        assert db.execute("SELECT kind FROM approval_db_operations").fetchall() == [("initialize",)]
    assert _entries(public_dir) == before

    copy_dir = tmp_path / "restored"
    copy_dir.mkdir()
    restored_path = copy_dir / private_path.name
    restored_path.write_bytes(private_path.read_bytes())
    private_path.parent.rename(tmp_path / "parked-private")
    public_dir.rename(tmp_path / "parked-public")
    copy_bytes = _entries(copy_dir)
    with closing(sqlite3.connect(restored_path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        with pytest.raises(ValueError, match="active private transaction"):
            restore_initial_approval_candidate(db, _RUN)
        db.execute("BEGIN")
        restored = restore_initial_approval_candidate(db, _RUN)
        assert restored == held
        saved = restored.candidate
        assert (saved.json_blob, saved.markdown_blob, saved.metadata) == (
            candidate.json_blob, candidate.markdown_blob, candidate.metadata,
        )
        assert (saved.decision_body, saved.frozen_supply, saved.traffic_rows) == (
            candidate.decision_body, candidate.frozen_supply, candidate.traffic_rows,
        )
    assert _entries(copy_dir) == copy_bytes


def test_candidate_store_obeys_caller_rollback(tmp_path):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(private_path.parent), _entries(public_dir)
    with pytest.raises(RuntimeError, match="synthetic caller failure"), store._transaction() as db:
        store_initial_approval_candidate(db, preparation, candidate)
        assert restore_initial_approval_candidate(db, _RUN).candidate == candidate
        raise RuntimeError("synthetic caller failure")
    assert (_entries(private_path.parent), _entries(public_dir)) == before
    with store._transaction() as db:
        assert restore_initial_approval_candidate(db, _RUN) is None


@pytest.mark.parametrize("case", ["event", "input", "renderer", "state", "bytes"])
def test_candidate_store_conflict_preserves_original_candidate(tmp_path, case):
    original = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, original)
    with store._transaction() as db:
        stored = store_initial_approval_candidate(db, preparation, original)
    candidate = original
    if case == "bytes":
        candidate = _rewrite(original, markdown=original.markdown_blob + b"\n")
    else:
        context = {
            "event": {"event_id": "other-event"}, "input": {"input_sha256": _sha(b"other")},
            "renderer": {"renderer_version": "other"}, "state": {"state_version": 6},
        }
        preparation = replace(preparation, **context[case])
    before = _entries(private_path.parent), _entries(public_dir)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match="^decision_conflict$"):
            store_initial_approval_candidate(db, preparation, candidate)
        assert restore_initial_approval_candidate(db, _RUN) == stored
    assert (_entries(private_path.parent), _entries(public_dir)) == before


@pytest.mark.parametrize(("case", "code"), [
    ("unregistered", _PROJECTION), ("registration", _PROJECTION), ("generation", _PROJECTION),
    ("cutoff", _PROJECTION), ("supply", _PROJECTION), ("rows", _PROJECTION),
    ("criteria", _PROJECTION), ("markdown", _MARKDOWN), ("absent_candidate", _PROJECTION),
])
def test_candidate_store_rejection_has_no_partial_rows(tmp_path, case, code):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(
        tmp_path, candidate, registered=case != "unregistered",
    )
    if case in ("registration", "generation", "cutoff", "supply", "rows"):
        overrides = {
            "registration": {"registration_event_id": "other-event"},
            "generation": {"registration_generation": 9},
            "cutoff": {"cutoff": 9}, "supply": {"frozen_supply": b"{}"},
            "rows": {"traffic_rows": ()},
        }
        preparation = replace(preparation, **overrides[case])
    elif case == "criteria":
        candidate = replace(candidate, criteria=b"{}", criteria_hash=_sha(b"{}"))
    elif case == "markdown":
        candidate = _rewrite(candidate, markdown=b"missing anchors")
    elif case == "absent_candidate":
        candidate = None
    before = _entries(private_path.parent), _entries(public_dir)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError) as caught:
            store_initial_approval_candidate(db, preparation, candidate)
        assert caught.value.code == code
        assert db.in_transaction
        assert restore_initial_approval_candidate(db, _RUN) is None
        assert db.execute("SELECT count(*) FROM approval_audit").fetchone() == (0,)
    assert (_entries(private_path.parent), _entries(public_dir)) == before


@pytest.mark.parametrize("commit", [False, True], ids=["before-commit", "after-commit"])
def test_candidate_store_process_exit_and_replay(tmp_path, commit):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    source = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_approval_candidate import _fixture, _preparation
from base_harness.approval_candidate_store import store_initial_approval_candidate
from base_harness.approval_initialization import ApprovalInitializationStore
store = ApprovalInitializationStore(Path(sys.argv[2]), Path(sys.argv[3]))
candidate = _fixture()
preparation = _preparation(candidate, sys.argv[4], int(sys.argv[5]))
with store._transaction() as db:
    db.execute("PRAGMA cache_size=1")
    store_initial_approval_candidate(db, preparation, candidate)
    if sys.argv[6] == "before":
        os._exit(86)
os._exit(86)
"""
    before = _entries(public_dir)
    result = subprocess.run([
        sys.executable, "-c", source, os.fspath(Path(__file__).resolve().parent),
        os.fspath(private_path.parent), os.fspath(public_dir),
        preparation.registration_event_id, str(preparation.registration_generation),
        "after" if commit else "before",
    ], check=False, timeout=10)
    assert result.returncode == 86
    with store._transaction() as db:
        previous = restore_initial_approval_candidate(db, _RUN)
        assert (previous is not None) == commit
        restored = store_initial_approval_candidate(db, preparation, candidate)
        if commit:
            assert previous == restored
        assert restored.candidate == candidate
        assert db.execute("SELECT count(*) FROM approval_candidates").fetchone() == (1,)
        assert db.execute("SELECT * FROM approval_audit").fetchall() == []
    assert _entries(public_dir) == before


def test_candidate_schema_migrates_v3_and_restore_checks_saved_bytes(tmp_path):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(public_dir)
    with closing(sqlite3.connect(private_path)) as db, db:
        db.execute("DROP TABLE IF EXISTS approval_publication_recoveries")
        db.execute("DROP TABLE IF EXISTS approval_publication_reservations")
        db.execute("DROP TABLE approval_candidate_failures")
        db.execute("DROP TABLE approval_candidates")
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=3")
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (14,)
        assert restore_initial_approval_candidate(db, _RUN) is None
        store_initial_approval_candidate(db, preparation, candidate)
    with closing(sqlite3.connect(private_path)) as db, db:
        changed = _rewrite(candidate, markdown=candidate.markdown_blob + b"\n")
        db.execute("UPDATE approval_candidates SET markdown_blob=?,metadata=?", (
            changed.markdown_blob, changed.metadata,
        ))
    damaged = _entries(private_path.parent)
    with closing(sqlite3.connect(private_path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
            restore_initial_approval_candidate(db, _RUN)
    assert (_entries(private_path.parent), _entries(public_dir)) == (damaged, before)


def _record_failure(store, preparation, candidate, code=_MARKDOWN):
    return record_initial_approval_candidate_failure(
        store, preparation, criteria_hash=candidate.criteria_hash,
        error=ApprovalCandidateError(code),
    )


def _failure_rows(db):
    return set(db.execute(
        "SELECT run,preparation_id,event_id,code FROM approval_candidate_failures",
    ))


def test_preparation_failure_audit_after_rollback_and_same_key_replay(tmp_path):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(private_path.parent), _entries(public_dir)
    with (
        pytest.raises(ApprovalCandidateError, match=f"^{_MARKDOWN}$") as failed,
        store._transaction() as db,
    ):
        db.execute("UPDATE approval_runs SET policy_snapshot=?", (b"rolled back fixture",))
        with pytest.raises(ValueError, match="close the active private"):
            _record_failure(store, preparation, candidate)
        rejected = _rewrite(candidate, markdown=b"no anchors")
        store_initial_approval_candidate(db, preparation, rejected)
    assert (_entries(private_path.parent), _entries(public_dir)) == before
    recorded = record_initial_approval_candidate_failure(
        store, preparation, criteria_hash=candidate.criteria_hash, error=failed.value,
    )
    expected_id = _sha(_raw([
        _VERSION, "candidate-prepare", _RUN, candidate.criteria_hash, preparation.cutoff,
        preparation.state_version, preparation.event_id, preparation.input_sha256,
        preparation.renderer_version,
    ]))
    assert (recorded.run, recorded.preparation_id, recorded.event_id, recorded.code) == (
        _RUN, expected_id, preparation.event_id, _MARKDOWN,
    )
    frozen = _entries(private_path.parent)
    assert _record_failure(store, preparation, candidate) == recorded
    assert _entries(private_path.parent) == frozen
    with store._transaction() as db:
        assert _failure_rows(db) == {(_RUN, expected_id, preparation.event_id, _MARKDOWN)}
        assert restore_initial_approval_candidate(db, _RUN) is None
        assert db.execute("SELECT state,policy_snapshot FROM approval_runs").fetchone() == (
            "registered", b'{"version":"fixed policy"}',
        )
        assert db.execute("SELECT * FROM approval_audit").fetchall() == []
        assert db.execute("SELECT kind FROM approval_db_operations").fetchall() == [("initialize",)]
    assert _entries(public_dir) == before[1]


def test_preparation_failure_separates_events_inputs_and_codes(tmp_path):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    with store._transaction() as db:
        committed = store_initial_approval_candidate(db, preparation, candidate)
        db.execute("INSERT INTO approval_audit(run,event_id,code) VALUES (?,?,'existing')", (
            _RUN, preparation.registration_event_id,
        ))
    # Downgrade to the genuine v4 schema and keep the current candidate and audit.
    with closing(sqlite3.connect(private_path)) as db, db:
        db.execute("DROP TABLE IF EXISTS approval_publication_recoveries")
        db.execute("DROP TABLE IF EXISTS approval_publication_reservations")
        db.execute("DROP TABLE approval_candidate_failures")
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=4")
    before = _entries(public_dir)
    original = _record_failure(store, preparation, candidate)
    same_preparation = _record_failure(store, preparation, candidate, _METADATA)
    changed_event = _record_failure(
        store, replace(preparation, event_id="other-event"), candidate,
    )
    changed_input = _record_failure(
        store, replace(preparation, input_sha256=_sha(b"other input")), candidate,
    )
    assert original.preparation_id == same_preparation.preparation_id == committed.preparation_id
    assert len({original.preparation_id, changed_event.preparation_id,
                changed_input.preparation_id}) == 3
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (14,)
        assert _failure_rows(db) == {
            (row.run, row.preparation_id, row.event_id, row.code)
            for row in (original, same_preparation, changed_event, changed_input)
        }
        assert restore_initial_approval_candidate(db, _RUN) == committed
        assert db.execute("SELECT event_id,code FROM approval_audit").fetchall() == [
            (preparation.registration_event_id, "existing"),
        ]
    assert _entries(public_dir) == before


def test_preparation_failure_rejects_unfixed_error_and_registration(tmp_path):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(private_path.parent), _entries(public_dir)
    with pytest.raises(ValueError, match="expected a fixed approval preparation error"):
        _record_failure(store, preparation, candidate, "publication_busy")
    with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
        _record_failure(store, replace(preparation, registration_generation=2), candidate)
    with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
        _record_failure(store, preparation, replace(candidate, criteria_hash=_sha(b"other")))
    assert (_entries(private_path.parent), _entries(public_dir)) == before
    missing = tmp_path / "missing-private"
    missing.mkdir(mode=0o700)
    with pytest.raises(FileNotFoundError):
        _record_failure(ApprovalInitializationStore(missing, public_dir), preparation, candidate)
    assert _entries(missing) == {}


def test_preparation_failure_propagates_sqlite_contention_then_replays(tmp_path, monkeypatch):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(private_path.parent), _entries(public_dir)
    locker = subprocess.Popen([
        sys.executable, "-c",
        "import sqlite3, sys; db=sqlite3.connect(sys.argv[1]); "
        "db.execute('BEGIN IMMEDIATE'); print('locked', flush=True); "
        "sys.stdin.read(); db.rollback()",
        os.fspath(private_path),
    ], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    real_connect = sqlite3.connect

    def without_wait(*args, **kwargs):
        kwargs["timeout"] = 0
        return real_connect(*args, **kwargs)

    try:
        assert locker.stdout.readline() == b"locked\n"
        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", without_wait)
            with pytest.raises(sqlite3.OperationalError) as busy:
                _record_failure(store, preparation, candidate)
            assert busy.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
        assert (_entries(private_path.parent), _entries(public_dir)) == before
    finally:
        locker.communicate(timeout=10)
    recorded = _record_failure(store, preparation, candidate)
    assert _record_failure(store, preparation, candidate) == recorded
    with store._transaction() as db:
        assert _failure_rows(db) == {
            (_RUN, recorded.preparation_id, preparation.event_id, _MARKDOWN),
        }
        assert restore_initial_approval_candidate(db, _RUN) is None
    assert _entries(public_dir) == before[1]


@pytest.mark.parametrize("commit", [False, True], ids=["before-commit", "after-commit"])
def test_preparation_failure_process_exit_around_audit_commit(tmp_path, commit):
    candidate = _fixture()
    store, preparation, private_path, public_dir = _private_layout(tmp_path, candidate)
    source = """
import os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_approval_candidate import _fixture, _preparation, _record_failure
from base_harness.approval_initialization import ApprovalInitializationStore

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is None and sys.argv[6] == "before":
            os._exit(86)
        result = super().__exit__(kind, value, traceback)
        if kind is None:
            os._exit(86)
        return result

connect = sqlite3.connect
sqlite3.connect = lambda *args, **kwargs: connect(*args, factory=Interrupted, **kwargs)
store = ApprovalInitializationStore(Path(sys.argv[2]), Path(sys.argv[3]))
candidate = _fixture()
preparation = _preparation(candidate, sys.argv[4], int(sys.argv[5]))
_record_failure(store, preparation, candidate)
"""
    before = _entries(public_dir)
    result = subprocess.run([
        sys.executable, "-c", source, os.fspath(Path(__file__).resolve().parent),
        os.fspath(private_path.parent), os.fspath(public_dir),
        preparation.registration_event_id, str(preparation.registration_generation),
        "after" if commit else "before",
    ], check=False, timeout=10)
    assert result.returncode == 86
    with store._transaction() as db:
        assert len(_failure_rows(db)) == int(commit)
        assert restore_initial_approval_candidate(db, _RUN) is None
    recorded = _record_failure(store, preparation, candidate)
    assert _record_failure(store, preparation, candidate) == recorded
    with store._transaction() as db:
        assert _failure_rows(db) == {
            (_RUN, recorded.preparation_id, preparation.event_id, _MARKDOWN),
        }
        assert db.execute("SELECT * FROM approval_audit").fetchall() == []
    assert _entries(public_dir) == before


def test_prepare_boundary_freezes_once_and_replays_success(tmp_path):
    candidate = _fixture()
    store, context, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(public_dir)
    observations = []

    def freeze(db):
        observations.append(db.in_transaction)
        assert db.execute("SELECT state FROM approval_runs").fetchone() == ("registered",)
        return context, candidate

    prepared = prepare_initial_approval_candidate(store, freeze)
    persisted = _entries(private_path.parent)
    assert prepare_initial_approval_candidate(store, freeze) == prepared
    assert observations == [True, True]
    assert _entries(private_path.parent) == persisted
    assert _entries(public_dir) == before
    with store._transaction() as db:
        assert _failure_rows(db) == set()
        assert restore_initial_approval_candidate(db, _RUN) == prepared
        assert db.execute("SELECT * FROM approval_audit").fetchall() == []


def test_prepare_boundary_audits_only_actual_storage_failure(tmp_path):
    candidate = _fixture()
    invalid = _rewrite(candidate, markdown=b"no anchors")
    store, context, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(private_path.parent), _entries(public_dir)
    claimed = ApprovalCandidateError(_MARKDOWN)

    def claimed_failure(db):
        raise claimed

    with pytest.raises(ApprovalCandidateError) as unverified:
        prepare_initial_approval_candidate(store, claimed_failure)
    assert unverified.value is claimed
    assert (_entries(private_path.parent), _entries(public_dir)) == before

    def freeze(db):
        db.execute("UPDATE approval_runs SET policy_snapshot=?", (b"synthetic rollback",))
        return context, invalid

    with pytest.raises(ApprovalCandidateError, match=f"^{_MARKDOWN}$"):
        prepare_initial_approval_candidate(store, freeze)
    preserved = _entries(private_path.parent)
    with pytest.raises(ApprovalCandidateError, match=f"^{_MARKDOWN}$"):
        prepare_initial_approval_candidate(store, freeze)
    assert _entries(private_path.parent) == preserved
    assert _entries(public_dir) == before[1]
    with store._transaction() as db:
        expected = _sha(_raw([
            _VERSION, "candidate-prepare", _RUN, candidate.criteria_hash, context.cutoff,
            context.state_version, context.event_id, context.input_sha256,
            context.renderer_version,
        ]))
        assert _failure_rows(db) == {(_RUN, expected, context.event_id, _MARKDOWN)}
        assert db.execute("SELECT state,policy_snapshot FROM approval_runs").fetchone() == (
            "registered", b'{"version":"fixed policy"}',
        )
        assert restore_initial_approval_candidate(db, _RUN) is None


@pytest.mark.parametrize("committed", [False, True], ids=["commit-not-applied", "commit-applied"])
def test_prepare_boundary_replays_after_uncertain_commit(tmp_path, monkeypatch, committed):
    candidate = _fixture()
    store, context, _, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(public_dir)
    real_connect = sqlite3.connect
    lost = ApprovalCandidateError(_MARKDOWN)

    class LostCommitResult(sqlite3.Connection):
        def __exit__(self, kind, value, traceback):
            if kind is not None:
                return super().__exit__(kind, value, traceback)
            if committed:
                super().__exit__(kind, value, traceback)
            else:
                self.rollback()
            raise lost

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", lambda *a, **kw: real_connect(
            *a, factory=LostCommitResult, **kw,
        ))
        with pytest.raises(ApprovalCandidateError) as error:
            prepare_initial_approval_candidate(store, lambda db: (context, candidate))
        assert error.value is lost
    with store._transaction() as db:
        existing = restore_initial_approval_candidate(db, _RUN)
        assert (existing is not None) == committed
        assert _failure_rows(db) == set()
    retried = prepare_initial_approval_candidate(store, lambda db: (context, candidate))
    assert retried.candidate == candidate
    if committed:
        assert retried == existing
    with store._transaction() as db:
        assert _failure_rows(db) == set()
    assert _entries(public_dir) == before


def test_prepare_boundary_leaves_no_audit_when_rollback_is_unconfirmed(tmp_path, monkeypatch):
    candidate = _fixture()
    invalid = _rewrite(candidate, markdown=b"no anchors")
    store, context, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(private_path.parent), _entries(public_dir)
    real_connect = sqlite3.connect

    class IncompleteRollback(sqlite3.Connection):
        def rollback(self):
            return None

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", lambda *a, **kw: real_connect(
            *a, factory=IncompleteRollback, **kw,
        ))
        with pytest.raises(RuntimeError, match="rollback did not complete") as failed:
            prepare_initial_approval_candidate(store, lambda db: (context, invalid))
        assert failed.value.__cause__.code == _MARKDOWN
    assert (_entries(private_path.parent), _entries(public_dir)) == before


@pytest.mark.parametrize(
    "committed", [False, True], ids=["exit-before-commit", "exit-after-commit"],
)
def test_prepare_boundary_process_exit_around_commit(tmp_path, committed):
    candidate = _fixture()
    store, context, private_path, public_dir = _private_layout(tmp_path, candidate)
    public_before = _entries(public_dir)
    source = """
import os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_approval_candidate import _fixture, _preparation
from base_harness.approval_candidate_store import prepare_initial_approval_candidate
from base_harness.approval_initialization import ApprovalInitializationStore

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None:
            return super().__exit__(kind, value, traceback)
        if sys.argv[6] == "after":
            super().__exit__(kind, value, traceback)
        os._exit(86)

connect = sqlite3.connect
sqlite3.connect = lambda *args, **kwargs: connect(*args, factory=Interrupted, **kwargs)
store = ApprovalInitializationStore(Path(sys.argv[2]), Path(sys.argv[3]))
candidate = _fixture()
context = _preparation(candidate, sys.argv[4], int(sys.argv[5]))
prepare_initial_approval_candidate(store, lambda db: (context, candidate))
"""
    result = subprocess.run([
        sys.executable, "-c", source, os.fspath(Path(__file__).resolve().parent),
        os.fspath(private_path.parent), os.fspath(public_dir),
        context.registration_event_id, str(context.registration_generation),
        "after" if committed else "before",
    ], check=False, timeout=10)
    assert result.returncode == 86
    with store._transaction() as db:
        prior = restore_initial_approval_candidate(db, _RUN)
        assert (prior is not None) == committed
        assert _failure_rows(db) == set()
    repeated = prepare_initial_approval_candidate(store, lambda db: (context, candidate))
    assert repeated.candidate == candidate
    if committed:
        assert repeated == prior
    with store._transaction() as db:
        assert _failure_rows(db) == set()
        assert db.execute("SELECT state FROM approval_runs").fetchone() == ("registered",)
    assert _entries(public_dir) == public_before


def test_prepare_boundary_propagates_audit_lock_with_original_failure(tmp_path, monkeypatch):
    candidate = _fixture()
    invalid = _rewrite(candidate, markdown=b"no anchors")
    store, context, private_path, public_dir = _private_layout(tmp_path, candidate)
    before = _entries(private_path.parent), _entries(public_dir)
    record = record_initial_approval_candidate_failure
    real_connect = sqlite3.connect

    def blocked_audit(*args, **kwargs):
        locker = subprocess.Popen([
            sys.executable, "-c",
            "import sqlite3, sys; db=sqlite3.connect(sys.argv[1]); "
            "db.execute('BEGIN IMMEDIATE'); print('locked', flush=True); sys.stdin.read()",
            os.fspath(private_path),
        ], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            assert locker.stdout.readline() == b"locked\n"
            with monkeypatch.context() as patch:
                def without_wait(*args, **kwargs):
                    kwargs["timeout"] = 0
                    return real_connect(*args, **kwargs)

                patch.setattr(sqlite3, "connect", without_wait)
                return record(*args, **kwargs)
        finally:
            locker.communicate(timeout=10)

    with monkeypatch.context() as patch:
        patch.setattr(
            approval_candidate_store, "record_initial_approval_candidate_failure", blocked_audit,
        )
        with pytest.raises(sqlite3.OperationalError) as failed:
            prepare_initial_approval_candidate(store, lambda db: (context, invalid))
        assert failed.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
        assert failed.value.__cause__.code == _MARKDOWN
    assert (_entries(private_path.parent), _entries(public_dir)) == before
    with pytest.raises(ApprovalCandidateError, match=f"^{_MARKDOWN}$"):
        prepare_initial_approval_candidate(store, lambda db: (context, invalid))
    with store._transaction() as db:
        assert len(_failure_rows(db)) == 1
        assert restore_initial_approval_candidate(db, _RUN) is None
    assert _entries(public_dir) == before[1]
