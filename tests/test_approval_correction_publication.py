import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import replace

import pytest
from test_approval_candidate import _entries
from test_approval_correction_confirmation import _recovered
from test_approval_correction_finalization import _finalize
from test_approval_correction_projection import _artifacts, _leak
from test_approval_correction_recovery import _pending, _protected, _take
from test_approval_correction_reservation import _prepare, _ready
from test_approval_correction_store import _correct
from test_approval_publication_confirmation import _publish

from base_harness import approval_correction_publication as corrections
from base_harness import approval_correction_store as candidates
from base_harness import approval_publication as publication
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import _payload_hash
from base_harness.approval_correction_publication import (
    _correction_publication_transaction,
    _publish_approval_correction,
)
from base_harness.approval_correction_reservation import prepare_approval_correction_publication
from base_harness.errors import TrafficStoreBusy
from base_harness.run_db import RunDB

_CONFLICT = "publication_conflict"
_MISMATCH = "publication_projection_mismatch"
_METADATA = "publication_metadata_invalid"


def _write(store, lease, *, clock=None, process=None, boot=None):
    with _correction_publication_transaction(store) as db:
        return _publish_approval_correction(
            store, db, lease, process_id=process or lease.process_id, boot_id=boot or lease.boot_id,
            clock_ns=clock or (lambda: lease.reserved_ns),
        )


def _original_rows(path):
    with RunDB(path).connect() as db:
        return (
            db.execute("SELECT * FROM public_reports WHERE revision=0").fetchall(),
            db.execute("SELECT * FROM decisions WHERE parent=''").fetchall(),
            db.execute("SELECT * FROM traffic_entries ORDER BY seq").fetchall(),
            db.execute("SELECT cutoff FROM runs").fetchall(),
        )


def _assert_correction(path, candidate, original):
    report = RunDB(path)
    assert report.report(candidate.run, "json", 1, validate_traffic=True) == candidate.json_blob
    assert report.report(candidate.run, "markdown", 1) == candidate.markdown_blob
    with report.connect() as db:
        assert db.execute("SELECT head FROM archive").fetchone() == (candidate.revision,)
        assert db.execute("SELECT current FROM runs").fetchone() == (candidate.decision_id,)
        assert db.execute(
            "SELECT parent,CAST(body AS BLOB) FROM decisions WHERE id=?", (candidate.decision_id,),
        ).fetchone() == (candidate.parent_id, candidate.decision_body)
        assert db.execute("SELECT CAST(meta AS BLOB) FROM public_reports WHERE revision=1"
                          ).fetchone() == (candidate.metadata,)
        assert db.execute("SELECT count(*) FROM public_reports").fetchone() == (2,)
        assert db.execute("SELECT count(*) FROM decisions").fetchone() == (2,)
        assert db.execute("SELECT count(*) FROM alerts").fetchone() == (0,)
    assert _original_rows(path) == original


def test_correction_publication_commits_fixed_artifacts_and_replays(tmp_path):
    store, private, public, _, request, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    with store._transaction() as db:
        protected = _protected(db)
    before_private = _entries(private.parent)
    first = _write(store, lease)
    assert (first.revision, first.decision_id, first.metadata, first.replayed) == (
        candidate.revision, candidate.decision_id, candidate.metadata, False,
    )
    sealed = _entries(public)
    assert _write(store, lease) == replace(first, replayed=True)
    assert _entries(public) == sealed
    assert _entries(private.parent) == before_private
    raw = sealed[path.name]
    assert request.note.encode() not in raw
    assert request.nonce not in raw and request.subject.encode() not in raw
    with store._transaction() as db:
        assert _protected(db) == protected
    detached = tmp_path / "restored"
    detached.mkdir()
    restored = detached / path.name
    restored.write_bytes(path.read_bytes())
    public.rename(tmp_path / "old-public")
    private.parent.rename(tmp_path / "old-private")
    freeze = _entries(detached)
    _assert_correction(restored, candidate, original)
    assert _entries(detached) == freeze


@pytest.mark.parametrize(("change", "code"), [
    ("other", _CONFLICT), ("parent", _METADATA), ("replay-damage", _METADATA),
])
def test_correction_publication_rechecks_existing_public_state(tmp_path, change, code):
    store, private, public, initial, request, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    with closing(sqlite3.connect(path)) as writer, writer:
        if change == "other":
            _publish(writer, _correct(initial.candidate, replace(request, request_id="ad" * 16)))
        elif change == "parent":
            writer.execute("UPDATE public_reports SET meta=meta || ' '")
        else:
            _publish(writer, _leak(candidate, request.note, "json-ascii"))
    before = _entries(private.parent), _entries(public)
    with pytest.raises(ApprovalCandidateError, match=f"^{code}$"):
        _write(store, lease)
    assert (_entries(private.parent), _entries(public)) == before


def test_correction_publication_requires_durable_owner_and_verified_candidate(tmp_path):
    store, _, public, _, request, candidate = _ready(tmp_path)
    before = _entries(public)
    with _correction_publication_transaction(store) as db:
        lease = _prepare(store, db, request, candidate).reservation
        with pytest.raises(ValueError, match="unchanged private write transaction"):
            _publish_approval_correction(
                store, db, lease, process_id=lease.process_id, boot_id=lease.boot_id,
                clock_ns=lambda: lease.reserved_ns,
            )
    with store._transaction() as db, pytest.raises(ValueError, match="private write transaction"):
        _publish_approval_correction(
            store, db, lease, process_id=lease.process_id, boot_id=lease.boot_id,
            clock_ns=lambda: lease.reserved_ns,
        )
    for wrong, kwargs in (
        (lease, {"process": "other"}), (lease, {"boot": "other"}),
        (replace(lease, audit_event_id="other"), {}),
        (replace(lease, generation=lease.generation + 1), {}),
    ):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _write(store, wrong, **kwargs)
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _write(store, lease, clock=lambda: lease.expires_ns)
    with store._transaction() as db:
        new = _take(db, lease).reservation
    for current in (lease, new):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _write(store, current)
    assert _entries(public) == before


def test_unverified_legacy_candidate_cannot_publish_with_matching_lease_fingerprint(tmp_path):
    store, private, public, _, _, _, lease = _pending(tmp_path)
    before = _entries(public)
    with closing(sqlite3.connect(private)) as db, db:
        keys = candidates._LEGACY_PAYLOAD
        fields = dict(zip(
            keys, db.execute(f"SELECT {', '.join(keys)} FROM approval_corrections").fetchone(),
            strict=True,
        ))
        fingerprint = _payload_hash(fields, keys)
        db.execute(
            "UPDATE approval_corrections SET parent_metadata=NULL,parent_markdown=NULL,"
            "payload_sha256=?", (fingerprint,),
        )
        db.execute("UPDATE approval_correction_reservations SET candidate_sha256=?", (fingerprint,))
    with pytest.raises(ApprovalCandidateError, match=f"^{_MISMATCH}$"):
        _write(store, replace(lease, candidate_sha256=fingerprint))
    assert _entries(public) == before


@pytest.mark.parametrize("fault", ["insert", "projection", "wal", "lease"])
def test_correction_publication_rolls_back_staged_rows(tmp_path, monkeypatch, fault):
    store, private, public, _, _, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    before = _entries(private.parent), _entries(public)
    stage = corrections._stage_correction

    def stage_then_fault(db, candidate):
        stage(db, candidate)
        if fault == "insert":
            raise OSError("injected write fault")
        if fault == "projection":
            db.execute("UPDATE traffic_entries SET method='staged-fault'")
        if fault == "wal":
            wal = public / "run.sqlite3-wal"
            stats = wal.stat()
            os.utime(wal, ns=(stats.st_atime_ns, stats.st_mtime_ns + 1_000_000_000))

    with monkeypatch.context() as patch:
        patch.setattr(corrections, "_stage_correction", stage_then_fault)
        if fault == "insert":
            with pytest.raises(OSError, match="injected write fault"):
                _write(store, lease)
        elif fault == "projection":
            with pytest.raises(ApprovalCandidateError, match=f"^{_MISMATCH}$"):
                _write(store, lease)
        elif fault == "wal":
            with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                _write(store, lease)
        else:
            ticks = iter((lease.reserved_ns, lease.reserved_ns, lease.expires_ns))
            with pytest.raises(TrafficStoreBusy, match="lease expired"):
                _write(store, lease, clock=ticks.__next__)
    assert (_entries(private.parent), _entries(public)) == before
    assert not _write(store, lease).replayed
    _assert_correction(path, candidate, original)


@pytest.mark.parametrize("lock", ["private", "public"])
def test_correction_publication_times_out_with_no_partial_commit(tmp_path, monkeypatch, lock):
    store, private, public, _, _, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    before = _entries(private.parent), _entries(public)
    monkeypatch.setattr(publication, "_LOCK_WAIT_SECONDS", 0.04)
    with closing(sqlite3.connect(private if lock == "private" else path)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        with pytest.raises(ApprovalCandidateError, match="^publication_busy$"):
            _write(store, lease)
        writer.rollback()
    assert (_entries(private.parent), _entries(public)) == before
    assert not _write(store, lease).replayed
    _assert_correction(path, candidate, original)


def test_correction_publication_can_use_explicit_retry_after_unpublished_recovery(tmp_path):
    store, _, public, _, request, candidate, _, lease = _recovered(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    assert _finalize(store, lease).state == "unpublished"
    with store._transaction() as db:
        new = prepare_approval_correction_publication(
            store, db, request, candidate, process_id="successor", boot_id=lease.boot_id,
            clock_ns=lambda: lease.reserved_ns, retry_unpublished=True,
        ).reservation
    assert new.generation > lease.generation
    with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
        _write(store, lease)
    assert not _write(store, new).replayed
    _assert_correction(path, candidate, original)


def test_large_correction_can_commit_without_mistaking_own_pages_for_wal_change(tmp_path):
    store, _, public, initial, request, _ = _ready(tmp_path)
    path = public / "run.sqlite3"
    diagnostics = (b"preserved public diagnostics\r\n" * 80_000)
    parent = _artifacts(initial.candidate, markdown=initial.candidate.markdown_blob + diagnostics)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "UPDATE public_reports SET markdown=?,meta=?", (parent.markdown_blob,
                                                          parent.metadata.decode()),
        )
    candidate = _correct(parent, request)
    title = "## 운영자 정정 · 1".encode()
    candidate = _artifacts(
        candidate, markdown=candidate.markdown_blob.replace(title, diagnostics + title),
    )
    original = _original_rows(path)
    with store._transaction() as db:
        lease = _prepare(store, db, request, candidate).reservation
    assert not _write(store, lease).replayed
    _assert_correction(path, candidate, original)


_CHILD = """
import os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_approval_correction_publication import _write
from base_harness.approval_correction_reservation import restore_approval_correction_reservation
from base_harness.approval_initialization import ApprovalInitializationStore
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    lease = restore_approval_correction_reservation(db, sys.argv[3], sys.argv[4])

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None:
            return super().__exit__(kind, value, traceback)
        if sys.argv[5] == "after":
            super().__exit__(kind, value, traceback)
        os._exit(86)

connect = sqlite3.connect
def interrupted(database, *args, **kwargs):
    if "run.sqlite3" in str(database):
        kwargs["factory"] = Interrupted
    return connect(database, *args, **kwargs)

if sys.argv[5] != "normal":
    sqlite3.connect = interrupted
result = _write(store, lease)
print("replayed" if result.replayed else "committed")
"""


@pytest.mark.parametrize("phase", ["before", "after"])
def test_correction_publication_retries_after_process_exit_at_public_commit(tmp_path, phase):
    store, private, public, _, _, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    before = _entries(private.parent)
    child = subprocess.run([
        sys.executable, "-c", _CHILD, os.fspath(private.parent), os.fspath(public),
        lease.run, lease.request_id, phase,
    ], timeout=10, check=False)
    assert child.returncode == 86
    with RunDB(path).connect() as db:
        assert db.execute("SELECT head FROM archive").fetchone() == (int(phase == "after"),)
        count = 2 if phase == "after" else 1
        assert db.execute("SELECT count(*) FROM public_reports").fetchone() == (count,)
        assert db.execute("SELECT count(*) FROM decisions").fetchone() == (count,)
    assert _entries(private.parent) == before
    assert _write(store, lease).replayed is (phase == "after")
    _assert_correction(path, candidate, original)


def test_correction_publication_multiprocess_duplicate_only_commits_once(tmp_path):
    _, private, public, _, _, candidate, lease = _pending(tmp_path)
    path = public / "run.sqlite3"
    original = _original_rows(path)
    before = _entries(private.parent)
    args = [
        sys.executable, "-c", _CHILD, os.fspath(private.parent), os.fspath(public),
        lease.run, lease.request_id, "normal",
    ]
    with (
        subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as first,
        subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as second,
    ):
        outcomes = {child.communicate(timeout=10)[0].strip() for child in (first, second)}
        assert first.returncode == second.returncode == 0
    assert outcomes == {"committed", "replayed"}
    assert _entries(private.parent) == before
    _assert_correction(path, candidate, original)
