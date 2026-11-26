import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from test_approval_candidate import _entries, _fixture, _raw, _rewrite, _sha
from test_approval_publication import _layout, _write
from test_approval_publication_confirmation import _publish

from base_harness import approval_correction_store as corrections
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import restore_initial_approval_candidate
from base_harness.approval_correction_store import (
    ApprovalCorrectionRequest,
    restore_approval_correction_candidate,
    store_approval_correction_candidate,
)
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.errors import TrafficStoreBusy

_MISMATCH = "publication_projection_mismatch"
_REQUEST_ID = "01" * 16
_NONCE = b"fixed-private-nonce".ljust(32, b"!")
_NOTE = "  승인 정정의 비공개 메모  "


def _correct(parent, request):
    template = _fixture(corrected=True, cutoff=parent.cutoff)
    report = json.loads(parent.json_blob)
    decision = report["settlement"]
    decision_id = _sha(_raw([
        "approval-workflow-v1", "correction", request.run, request.parent_decision_id,
        request.request_id,
    ]))
    note_hash = _sha(request.nonce + json.dumps(request.note, ensure_ascii=True).encode())
    next_revision = parent.revision + 1
    decision.update(
        id=decision_id, parent=request.parent_decision_id, assessment="incomplete",
        objective_outcome="incomplete",
        correction={
            "kind": request.kind, "request_id": request.request_id, "note_sha256": note_hash,
        },
    )
    report["revision"] = next_revision
    for row in report["work_records"].values():
        row["revision"] = next_revision
    markdown = template.markdown_blob.replace(template.decision_id.encode(), decision_id.encode())
    markdown = markdown.replace(b"a" * 64, note_hash.encode())
    markdown = markdown.replace(
        "정정 · 1".encode(), f"정정 · {next_revision}".encode(),
    )
    json_blob = json.dumps(report, ensure_ascii=False, indent=2).encode() + b"\r\n"
    meta = json.loads(template.metadata)
    meta.update(
        revision=next_revision, decision_id=decision_id,
        json_sha256=_sha(json_blob), markdown_sha256=_sha(markdown),
    )
    return replace(
        parent, revision=next_revision, previous_revision=parent.revision,
        parent_id=request.parent_decision_id, decision_id=decision_id, decision_body=_raw(decision),
        json_blob=json_blob, markdown_blob=markdown, metadata=_raw(meta),
    )


def _prepared(tmp_path, *, empty=False, published=True):
    store, _, lease, parent, private, public = _layout(tmp_path, empty=empty)
    with store._transaction() as db:
        initial = restore_initial_approval_candidate(db, parent.run)
    if published:
        _write(store, lease)
    registration = initial.preparation
    request = ApprovalCorrectionRequest(
        run=parent.run, registration_event_id=registration.registration_event_id,
        registration_generation=registration.registration_generation,
        subject="synthetic-operator", request_id=_REQUEST_ID, parent_decision_id=parent.decision_id,
        kind="operator_downgrade", note=_NOTE, nonce=_NONCE,
    )
    return store, private, public, initial, request, _correct(parent, request)


@pytest.mark.parametrize("empty", [False, True])
def test_correction_store_replays_and_restores_fixed_bytes_after_public_head_moves(tmp_path, empty):
    store, private, public, initial, request, candidate = _prepared(tmp_path, empty=empty)
    before = _entries(public)
    expected_hash = _sha(json.dumps({
        "parent_decision_id": initial.candidate.decision_id, "correction_request_id": _REQUEST_ID,
        "kind": "operator_downgrade", "note": _NOTE,
    }, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode())
    with store._transaction() as db:
        stored = store_approval_correction_candidate(store, db, request, candidate)
        assert (stored.request, stored.request_sha256) == (request, expected_hash)
        assert stored.parent_json == initial.candidate.json_blob
        assert stored.candidate == candidate
        assert db.execute("SELECT count(*) FROM approval_publication_reservations").fetchone() == (
            1,
        )
        assert db.execute("SELECT count(*) FROM approval_audit").fetchone() == (0,)
    assert _entries(public) == before
    reported = (public / "run.sqlite3").read_bytes()
    assert _NOTE.encode() not in reported and _NONCE not in reported
    # Model a later public commit through the synthetic fixture only.
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
    after = _entries(public)
    with store._transaction() as db:
        assert store_approval_correction_candidate(store, db, request, candidate) == stored
    assert _entries(public) == after

    moved = tmp_path / "restored-private"
    moved.mkdir(mode=0o700)
    restored = moved / private.name
    restored.touch(mode=0o600)
    restored.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "parked-private")
    public.rename(tmp_path / "parked-public")
    detached = ApprovalInitializationStore(moved, public)
    with detached._transaction(create=False) as db:
        reconstructed = restore_approval_correction_candidate(db, request.run, _REQUEST_ID)
        assert reconstructed == stored and reconstructed.candidate == candidate
        assert reconstructed.parent_json == initial.candidate.json_blob
        assert restore_initial_approval_candidate(db, request.run) == initial
        assert store_approval_correction_candidate(detached, db, request, candidate) == stored
    assert _entries(tmp_path / "parked-public") == after


@pytest.mark.parametrize("field", ["subject", "note", "nonce", "candidate", "registration"])
def test_correction_same_request_different_input_conflicts(tmp_path, field):
    store, private, public, _, request, candidate = _prepared(tmp_path)
    with store._transaction() as db:
        original = store_approval_correction_candidate(store, db, request, candidate)
    before = _entries(private.parent), _entries(public)
    changed_request, changed_candidate = request, candidate
    if field == "subject":
        changed_request = replace(request, subject="other-principal")
    elif field == "note":
        changed_request = replace(request, note=request.note + "x")
    elif field == "nonce":
        changed_request = replace(request, nonce=b"z" * 32)
    elif field == "registration":
        changed_request = replace(request, registration_generation=2)
    else:
        changed_candidate = _rewrite(candidate, markdown=candidate.markdown_blob + b"\r\n")
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match="^decision_conflict$"):
            store_approval_correction_candidate(store, db, changed_request, changed_candidate)
        assert restore_approval_correction_candidate(db, request.run, _REQUEST_ID) == original
    assert (_entries(private.parent), _entries(public)) == before


@pytest.mark.parametrize(("change", "code"), [
    ("no-parent", "publication_conflict"), ("different-parent", "publication_conflict"),
    ("downgraded", "invalid_transition"), ("wrong-request-id", _MISMATCH),
    ("wrong-revision", "publication_conflict"), ("wrong-nonce", _MISMATCH),
    ("basis", _MISMATCH), ("traffic-column", _MISMATCH), ("registration", _MISMATCH),
    ("malformed-id", "invalid_transition"), ("empty-note", "invalid_transition"),
    ("oversize-note", "invalid_transition"),
])
def test_correction_refuses_unbound_parent_request_or_projection(tmp_path, change, code):
    store, private, public, initial, request, candidate = _prepared(
        tmp_path, published=change != "no-parent",
    )
    if change == "different-parent":
        request = replace(request, parent_decision_id="different")
        candidate = _correct(initial.candidate, request)
    if change == "downgraded":
        with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
            _publish(db, candidate)
        request = replace(request, request_id="02" * 16, parent_decision_id=candidate.decision_id)
        candidate = _correct(candidate, request)
    if change == "wrong-request-id":
        request = replace(request, request_id="02" * 16)
    if change == "wrong-revision":
        candidate = _correct(replace(initial.candidate, revision=1), request)
    if change == "wrong-nonce":
        request = replace(request, nonce=b"z" * 32)
    if change == "basis":
        doc = json.loads(candidate.json_blob)
        doc["settlement"]["basis"] = {"flag": True}
        candidate = _rewrite(candidate, document=doc, decision_body=_raw(doc["settlement"]))
    if change == "traffic-column":
        row, *rest = candidate.traffic_rows
        candidate = replace(candidate, traffic_rows=(replace(row, method="MISMATCH"), *rest))
    if change == "registration":
        request = replace(request, registration_generation=2)
    if change == "malformed-id":
        request = replace(request, request_id="AB" * 16)
    if change == "empty-note":
        request = replace(request, note=" \t")
    if change == "oversize-note":
        request = replace(request, note="가" * 1366)
    before = _entries(private.parent), _entries(public)
    with store._transaction() as db:
        with pytest.raises(ApprovalCandidateError, match=f"^{code}$"):
            store_approval_correction_candidate(store, db, request, candidate)
        assert db.execute("SELECT count(*) FROM approval_corrections").fetchone() == (0,)
    assert (_entries(private.parent), _entries(public)) == before


def test_correction_store_joins_caller_rollback_and_migrates_v9(tmp_path):
    store, private, public, initial, request, candidate = _prepared(tmp_path)
    with closing(sqlite3.connect(private)) as db, db:
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=9")
    before = _entries(public)
    with pytest.raises(RuntimeError, match="caller abort"), store._transaction() as db:
        store_approval_correction_candidate(store, db, request, candidate)
        raise RuntimeError("caller abort")
    with closing(sqlite3.connect(private)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (9,)
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (13,)
        assert restore_initial_approval_candidate(db, request.run) == initial
        assert restore_approval_correction_candidate(db, request.run, _REQUEST_ID) is None
        store_approval_correction_candidate(store, db, request, candidate)
    assert _entries(public) == before


def test_correction_restore_rejects_damaged_parent_payload(tmp_path):
    store, private, public, _, request, candidate = _prepared(tmp_path)
    with store._transaction() as db:
        store_approval_correction_candidate(store, db, request, candidate)
    with closing(sqlite3.connect(private)) as db, db:
        db.execute("UPDATE approval_corrections SET parent_json=?", (b"{}",))
    before = _entries(private.parent), _entries(public)
    with store._transaction() as db, pytest.raises(ApprovalCandidateError, match=f"^{_MISMATCH}$"):
        restore_approval_correction_candidate(db, request.run, _REQUEST_ID)
    assert (_entries(private.parent), _entries(public)) == before


def test_correction_does_not_store_parent_if_public_wal_changes(tmp_path, monkeypatch):
    store, private, public, _, request, candidate = _prepared(tmp_path)
    baseline = _entries(private.parent)
    check_traffic = corrections._validate_candidate_traffic
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            writer.execute("UPDATE archive SET ended_at='warm'")
        changed = []

        def check_then_compete(db, candidate):
            check_traffic(db, candidate)
            with writer:
                writer.execute("UPDATE archive SET ended_at='competing-commit'")
            changed.append(_entries(public))

        with monkeypatch.context() as patch:
            patch.setattr(corrections, "_validate_candidate_traffic", check_then_compete)
            with store._transaction() as db:
                with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                    store_approval_correction_candidate(store, db, request, candidate)
                assert restore_approval_correction_candidate(db, request.run, _REQUEST_ID) is None
        assert _entries(private.parent) == baseline
        assert _entries(public) == changed[0]
        with store._transaction() as db:
            store_approval_correction_candidate(store, db, request, candidate)
        assert _entries(public) == changed[0]
