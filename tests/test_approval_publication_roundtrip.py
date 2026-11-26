import hashlib
import json
import shutil
import sqlite3
from contextlib import closing

from test_approval_candidate import _entries, _private_layout
from test_approval_correction_store import _NONCE, _NOTE, _REQUEST_ID, _correct
from test_approval_publication import _candidate_with_two_rows

from base_harness.approval_candidate_store import prepare_initial_approval_candidate
from base_harness.approval_correction_publication import (
    _finalize_current_approval_correction,
    _publish_approval_correction_with_failure_audit,
)
from base_harness.approval_correction_reservation import (
    prepare_approval_correction_publication,
    restore_approval_correction_reservation,
)
from base_harness.approval_correction_store import ApprovalCorrectionRequest
from base_harness.approval_publication import (
    _finalize_current_initial_approval,
    _publish_initial_approval_with_failure_audit,
)
from base_harness.approval_publication_reservation import (
    InitialPublicationRequest,
    reserve_initial_approval_publication,
    restore_initial_publication_reservation,
)
from base_harness.report.revision_view import load_revision_view
from base_harness.run_db import RunDB
from base_harness.traffic import TrafficStore


def _assert_detached_archive(path, initial, correction, request):
    before = _entries(path.parent)
    assert set(before) == {path.name}
    archive = RunDB(path)
    candidates = (initial, correction)
    manifest = load_revision_view(path.parent, initial.run, None, None, False)
    assert manifest["schema_version"] == 2
    assert [
        (row["revision"], row["decision_id"], row["json_sha256"], row["markdown_sha256"])
        for row in manifest["revisions"]
    ] == [
        (c.revision, c.decision_id, hashlib.sha256(c.json_blob).hexdigest(),
         hashlib.sha256(c.markdown_blob).hexdigest())
        for c in candidates
    ]
    assert archive.run_id() == initial.run
    assert archive.history(initial.run) == [json.loads(c.metadata) for c in candidates]
    assert archive.outcome(initial.run) == json.loads(correction.decision_body)
    for candidate in candidates:
        report = archive.report(initial.run, "json", candidate.revision, validate_traffic=True)
        assert report == candidate.json_blob
        markdown = archive.report(initial.run, "markdown", candidate.revision)
        assert markdown == candidate.markdown_blob
        document = json.loads(report)
        assert document["settlement"] == json.loads(candidate.decision_body)
        detail = load_revision_view(path.parent, initial.run, candidate.revision, None, False)
        assert detail["revision"] == detail["decision_revision"] == candidate.revision
        assert detail["settlement"] == json.loads(candidate.decision_body)
        assert detail["metadata"] == json.loads(candidate.metadata)
        assert detail["items"] == detail["settlement"]["work_items"]
        supply = document["reviewed_evidence_supply"]
        recorded_traffic = {
            (row.transaction_id, row.worker_run_id): json.loads(row.record_json)
            for row in candidate.traffic_rows
        }
        fixed_supply = json.loads(candidate.frozen_supply)
        for kind, group in supply.items():
            for index, ref in enumerate(group["items"]):
                fixed = fixed_supply[kind]["items"][index]
                assert (ref["id"], ref["worker_run_id"]) == (fixed["id"], fixed["worker_run_id"])
                data = (
                    recorded_traffic[ref["id"], ref["worker_run_id"]]
                    if kind == "traffic" else fixed["data"]
                )
                encoded = json.dumps(
                    data, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                ).encode()
                assert hashlib.sha256(encoded).hexdigest() == ref["sha256"]
    assert archive.report(initial.run, "json") == correction.json_blob

    with archive.connect() as db:
        archive._check_tables(db)
        assert db.execute("SELECT head FROM archive").fetchone() == (correction.revision,)
        assert db.execute("SELECT cutoff,current FROM runs").fetchone() == (
            initial.cutoff, correction.decision_id,
        )
        assert set(db.execute(
            "SELECT id,run,parent,CAST(body AS BLOB) FROM decisions",
        )) == {(c.decision_id, c.run, c.parent_id, c.decision_body) for c in candidates}
        assert db.execute(
            "SELECT revision,CAST(meta AS BLOB) FROM public_reports ORDER BY revision",
        ).fetchall() == [(c.revision, c.metadata) for c in candidates]
        rows = db.execute(
            "SELECT transaction_id,worker_run_id,CAST(record_json AS BLOB) FROM traffic_entries",
        ).fetchall()
        assert sorted(rows) == sorted(
            (row.transaction_id, row.worker_run_id, row.record_json) for row in initial.traffic_rows
        )
    with TrafficStore(path, read_only=True) as traffic:
        entries = traffic.search(run_id=initial.run)
    assert sorted((entry.transaction_id, entry.worker_run_id) for entry in entries) == sorted(
        (row.transaction_id, row.worker_run_id) for row in initial.traffic_rows
    )
    for private_value in (request.note.strip().encode(), request.nonce, request.subject.encode()):
        assert private_value not in before[path.name]
    assert _entries(path.parent) == before


def _build_public_copies(tmp_path, initial=None):
    if initial is None:
        initial = _candidate_with_two_rows()
    store, preparation, private, public = _private_layout(tmp_path, initial)
    request = ApprovalCorrectionRequest(
        run=initial.run,
        registration_event_id=preparation.registration_event_id,
        registration_generation=preparation.registration_generation,
        subject="private-roundtrip-operator",
        request_id=_REQUEST_ID,
        parent_decision_id=initial.decision_id,
        kind="operator_downgrade",
        note=_NOTE,
        nonce=_NONCE,
    )
    correction = _correct(initial, request)
    # These frozen inputs are the byte and reference oracle for both copies.
    first_owner = dict(process_id="initial-writer", boot_id="roundtrip-boot")
    next_owner = dict(process_id="correction-writer", boot_id="roundtrip-boot")

    def first_clock():
        return 4_000_000_000

    def next_clock():
        return 4_000_000_001

    def synthetic_settlement_precondition(db):
        # Authority and final review are supplied by the caller of these storage operations.
        assert db.in_transaction

    prepared = prepare_initial_approval_candidate(store, lambda db: (preparation, initial))
    initial_request = InitialPublicationRequest(
        run=initial.run, request_key="initial-attempt", preparation_id=prepared.preparation_id,
        decision_id=initial.decision_id, **first_owner,
    )
    with store._transaction() as db:
        reservation = reserve_initial_approval_publication(
            db, initial_request, clock_ns=first_clock,
        )
    assert reservation.status == "recorded"
    first_write = _publish_initial_approval_with_failure_audit(
        store, reservation.reservation, **first_owner, clock_ns=first_clock,
        check_settlement=synthetic_settlement_precondition,
    )
    assert (first_write.revision, first_write.decision_id, first_write.replayed) == (
        0, initial.decision_id, False,
    )
    first_result = _finalize_current_initial_approval(
        store, reservation.reservation, **first_owner, clock_ns=first_clock,
    )
    assert first_result.state == "published"
    assert first_result.reservation.published

    path = public / "run.sqlite3"
    backup_dir = tmp_path / "backup"
    backup_dir.mkdir()
    backup = backup_dir / path.name
    with closing(sqlite3.connect(path)) as pinned:
        pinned.execute("BEGIN")
        assert pinned.execute("SELECT head FROM archive").fetchone() == (0,)
        checkpointed_initial = path.read_bytes()
        with store._transaction() as db:
            reserved = prepare_approval_correction_publication(
                store, db, request, correction, **next_owner, clock_ns=next_clock,
            )
        assert reserved.status == "recorded"
        second_write = _publish_approval_correction_with_failure_audit(
            store, reserved.reservation, **next_owner, clock_ns=next_clock,
            check_settlement=synthetic_settlement_precondition,
        )
        assert (second_write.revision, second_write.decision_id, second_write.replayed) == (
            1, correction.decision_id, False,
        )
        second_result = _finalize_current_approval_correction(
            store, reserved.reservation, **next_owner, clock_ns=next_clock,
        )
        assert second_result.state == second_result.reservation.resolution == "published"

        assert pinned.execute("SELECT head FROM archive").fetchone() == (0,)
        assert path.read_bytes() == checkpointed_initial
        assert path.with_name(path.name + "-wal").stat().st_size > 0
        RunDB(path).backup(backup)

    with store._transaction(create=False) as db:
        assert restore_initial_publication_reservation(
            db, initial.run, initial_request.request_key,
        ) == first_result.reservation
        assert restore_approval_correction_reservation(
            db, initial.run, request.request_id,
        ) == second_result.reservation

    closed_dir = tmp_path / "closed-copy"
    closed_dir.mkdir()
    closed_copy = closed_dir / path.name
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
    shutil.copyfile(path, closed_copy)
    public.rename(tmp_path / "parked-public")
    private.parent.rename(tmp_path / "parked-private")
    assert not public.exists() and not private.parent.exists()

    return (closed_copy, backup), initial, correction, request


def test_initial_and_correction_restore_from_closed_archive_and_live_backup(tmp_path):
    copies, initial, correction, request = _build_public_copies(tmp_path)
    for restored in copies:
        _assert_detached_archive(restored, initial, correction, request)
