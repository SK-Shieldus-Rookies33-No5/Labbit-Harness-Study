import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from test_approval_candidate import _entries
from test_approval_correction_projection import _leak
from test_approval_correction_recovery import _pending, _protected, _take
from test_approval_correction_store import _correct
from test_approval_publication_confirmation import _publish

from base_harness import approval_correction_reservation as reservations
from base_harness import approval_correction_store as corrections
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import _payload_hash
from base_harness.approval_correction_reservation import confirm_approval_correction_publication
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.errors import TrafficStoreBusy

_META = "publication_metadata_invalid"
_PROJECTION = "publication_projection_mismatch"
_CONFLICT = "publication_conflict"


def _recovered(root):
    layout = _pending(root)
    store, *_, old = layout
    with store._transaction() as db:
        lease = _take(db, old).reservation
    return (*layout, lease)


def _confirm(store, lease, *, clock=None, process=None, boot=None):
    return confirm_approval_correction_publication(
        store, lease, process_id=process or lease.process_id, boot_id=boot or lease.boot_id,
        clock_ns=clock or (lambda: lease.reserved_ns),
    )


@pytest.mark.parametrize(("case", "state", "code"), [
    ("parent-only", "unpublished", None),
    ("match", "matching_publication", None),
    ("other", "rejected", _CONFLICT),
    ("parent-bytes", "rejected", _META),
    ("target-bytes", "rejected", _META),
    ("private-text", "rejected", _META),
    ("target-body", "rejected", _PROJECTION),
    ("traffic", "rejected", _PROJECTION),
    ("parent-traffic", "rejected", _PROJECTION),
    ("parent-missing", "rejected", _META),
    ("target-missing", "rejected", _META),
    ("initialized-only", "rejected", _PROJECTION),
])
def test_correction_confirmation_compares_frozen_candidate(tmp_path, case, state, code):
    store, private, public, initial, request, candidate, _, lease = _recovered(tmp_path)
    path = public / "run.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        if case not in ("parent-only", "parent-traffic", "initialized-only"):
            target = candidate
            if case == "other":
                target = _correct(initial.candidate, replace(request, request_id="ad" * 16))
            if case == "private-text":
                target = _leak(candidate, request.note, "json-ascii")
            _publish(db, target)
        if case in ("parent-bytes", "target-bytes"):
            revision = 0 if case == "parent-bytes" else candidate.revision
            db.execute("UPDATE public_reports SET meta=meta || ' ' WHERE revision=?", (revision,))
        if case == "target-body":
            db.execute("UPDATE decisions SET body=body || ' ' WHERE id=?", (candidate.decision_id,))
        if case in ("traffic", "parent-traffic"):
            db.execute("UPDATE traffic_entries SET method='wrong'")
        if case in ("parent-missing", "target-missing"):
            revision = 0 if case == "parent-missing" else candidate.revision
            db.execute("DELETE FROM public_reports WHERE revision=?", (revision,))
        if case == "initialized-only":
            for table in ("public_reports", "decisions", "traffic_entries"):
                db.execute(f"DELETE FROM {table}")
            db.execute("UPDATE archive SET head=NULL,ended_at=''")
            db.execute("UPDATE runs SET current=NULL,cutoff=NULL")
    before = _entries(private.parent), _entries(public)
    result = _confirm(store, lease)
    assert (result.reservation, result.state, result.error_code) == (lease, state, code)
    assert _confirm(store, lease) == result
    assert request.note not in repr(result)
    assert (_entries(private.parent), _entries(public)) == before


def test_correction_confirmation_checks_lease_identity_and_expiration(tmp_path):
    store, private, public, _, _, candidate, old, lease = _recovered(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
    before = _entries(private.parent), _entries(public)
    for wrong, kwargs in (
        (old, {}), (lease, {"process": "other"}), (lease, {"boot": "other"}),
        (replace(lease, attempt_id="other"), {}), (replace(lease, audit_event_id="other"), {}),
        (replace(lease, request_id="ad" * 16), {}),
    ):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _confirm(store, wrong, **kwargs)
    ticks = iter((lease.reserved_ns, lease.expires_ns))
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _confirm(store, lease, clock=ticks.__next__)
    assert (_entries(private.parent), _entries(public)) == before
    assert _confirm(store, lease).state == "matching_publication"


@pytest.mark.parametrize("change", ["wal", "inode"])
def test_correction_confirmation_detects_public_file_change(tmp_path, monkeypatch, change):
    store, private, public, _, _, candidate, _, lease = _recovered(tmp_path)
    path = public / "run.sqlite3"
    inspect = reservations._observe_corrected_revision
    before = _entries(private.parent)
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            _publish(writer, candidate)
        if change == "inode":
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        after_change = []

        def observe_and_change(db, fixed, parent):
            observed = inspect(db, fixed, parent)
            if change == "wal":
                with writer:
                    writer.execute("UPDATE archive SET ended_at='competing-commit'")
            else:
                original = path.read_bytes()
                path.rename(public / "prior")
                path.write_bytes(original)
            after_change.append(_entries(public))
            return observed

        with monkeypatch.context() as patch:
            patch.setattr(reservations, "_observe_corrected_revision", observe_and_change)
            if change == "wal":
                with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                    _confirm(store, lease)
            else:
                result = _confirm(store, lease)
                assert (result.state, result.error_code) == ("unconfirmed", _PROJECTION)
        assert _entries(public) == after_change[0]
        if change == "wal":
            assert _confirm(store, lease).state == "matching_publication"
            assert _entries(public) == after_change[0]
    assert _entries(private.parent) == before


def test_correction_confirmation_uses_bound_public_file_after_detached_private_restore(tmp_path):
    store, private, public, _, request, candidate, _, lease = _recovered(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
    before = _entries(public)
    with store._transaction() as db:
        protected = _protected(db)
    moved = tmp_path / "restored-private"
    moved.mkdir(mode=0o700)
    restored = moved / private.name
    restored.touch(mode=0o600)
    restored.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "old-private")
    detached = ApprovalInitializationStore(moved, public)
    frozen = _entries(moved)
    assert _confirm(detached, lease).state == "matching_publication"
    with detached._transaction() as db:
        assert _protected(db) == protected
    assert _entries(moved) == frozen
    assert _entries(public) == before
    public.rename(tmp_path / "parked")
    public.mkdir()
    (public / "run.sqlite3").write_bytes(before["run.sqlite3"])
    replaced = _confirm(detached, lease)
    assert (replaced.state, replaced.error_code) == ("unconfirmed", _PROJECTION)
    assert request.note.encode() not in before["run.sqlite3"]
    assert _entries(moved) == frozen
    assert _entries(tmp_path / "parked") == before


def test_legacy_correction_cannot_bypass_confirmation_with_rehashed_payload(tmp_path):
    store, private, public, _, request, candidate, _, lease = _recovered(tmp_path)
    leaked = _leak(candidate, request.note, "json-ascii")
    with closing(sqlite3.connect(private)) as db, db:
        keys = corrections._LEGACY_PAYLOAD
        fields = dict(zip(
            keys, db.execute(f"SELECT {', '.join(keys)} FROM approval_corrections").fetchone(),
            strict=True,
        ))
        fields.update(json_blob=leaked.json_blob, metadata=leaked.metadata)
        fingerprint = _payload_hash(fields, keys)
        db.execute(
            "UPDATE approval_corrections SET parent_metadata=NULL,parent_markdown=NULL,"
            "json_blob=?,metadata=?,payload_sha256=?",
            (leaked.json_blob, leaked.metadata, fingerprint),
        )
        db.execute("UPDATE approval_correction_reservations SET candidate_sha256=?", (fingerprint,))
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, leaked)
    before = _entries(private.parent), _entries(public)
    with pytest.raises(ApprovalCandidateError, match=f"^{_PROJECTION}$"):
        _confirm(store, replace(lease, candidate_sha256=fingerprint))
    assert (_entries(private.parent), _entries(public)) == before
