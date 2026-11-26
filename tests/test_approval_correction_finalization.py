import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier

import pytest
from test_approval_candidate import _entries
from test_approval_correction_confirmation import _confirm, _recovered
from test_approval_correction_recovery import _protected, _take
from test_approval_correction_reservation import _prepare
from test_approval_correction_store import _correct
from test_approval_publication_confirmation import _publish

from base_harness import approval_correction_reservation as reservations
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_correction_reservation import (
    finalize_approval_correction_publication,
    prepare_approval_correction_publication,
    restore_approval_correction_reservation,
)
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.errors import TrafficStoreBusy

_META = "publication_metadata_invalid"
_PROJECTION = "publication_projection_mismatch"
_CONFLICT = "publication_conflict"


def _finalize(store, lease, clock=None):
    return finalize_approval_correction_publication(
        store, lease, process_id=lease.process_id, boot_id=lease.boot_id,
        clock_ns=clock or (lambda: lease.reserved_ns),
    )


def _audits(db):
    return db.execute(
        "SELECT run,event_id,attempt_id,code FROM approval_audit WHERE correction=1",
    ).fetchall()


@pytest.mark.parametrize(("case", "state", "code"), [
    ("same", "published", None), ("parent-only", "unpublished", None),
    ("parent-whitespace", "unpublished", None), ("other", "rejected", _CONFLICT),
    ("damage", "rejected", _META), ("owned-file-lost", "unconfirmed", _PROJECTION),
])
def test_finalize_correction_from_fresh_snapshot(tmp_path, case, state, code):
    store, private, public, initial, request, candidate, _, lease = _recovered(tmp_path)
    path = public / "run.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        if case == "same":
            assert _confirm(store, lease).state == "unpublished"
            _publish(db, candidate)
        elif case == "other":
            _publish(db, _correct(initial.candidate, replace(request, request_id="ad" * 16)))
        elif case == "damage":
            db.execute("UPDATE public_reports SET meta=meta || ' '")
        elif case == "parent-whitespace":
            db.execute("UPDATE decisions SET body=body || ' '")
    if case == "owned-file-lost":
        path.rename(public / "parked")
        path.write_bytes((public / "parked").read_bytes())
    before = _entries(private.parent), _entries(public)
    result = _finalize(store, lease)
    assert (result.state, result.error_code) == (state, code)
    if state == "unconfirmed":
        assert result.reservation == lease
        assert _entries(private.parent) == before[0]
    else:
        assert result.reservation == replace(
            lease, requires_confirmation=False, resolution=state, failure_code=code,
        )
        assert _finalize(store, lease, lambda: lease.expires_ns) == result
    with store._transaction() as db:
        expected = [(lease.run, lease.audit_event_id, lease.attempt_id, code)]
        assert _audits(db) == (expected if state == "rejected" else [])
        assert restore_approval_correction_reservation(db, lease.run, lease.request_id) == (
            result.reservation
        )
        if state == "published":
            assert _prepare(store, db, request, candidate).status == "published"
            different = replace(request, request_id="ad" * 16)
            with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
                _prepare(store, db, different, _correct(initial.candidate, different))
    assert _entries(public) == before[1]


def test_only_explicit_unpublished_retry_allocates_new_ids_for_same_candidate(tmp_path):
    store, _, public, _, request, candidate, _, lease = _recovered(tmp_path)
    assert _finalize(store, lease).state == "unpublished"
    before = _entries(public)
    with store._transaction() as db:
        assert _prepare(store, db, request, candidate).status == "unpublished"
        new = prepare_approval_correction_publication(
            store, db, request, candidate, process_id="successor", boot_id="boot-1",
            clock_ns=lambda: lease.reserved_ns, retry_unpublished=True,
        ).reservation
        assert new.generation == lease.generation + 1
        assert (new.attempt_id, new.audit_event_id) != (lease.attempt_id, lease.audit_event_id)
        assert new.candidate_sha256 == lease.candidate_sha256
        assert new.request_audit_event_id == lease.request_audit_event_id
        assert _prepare(
            store, db, request, candidate, process="successor", now=new.reserved_ns,
        ).status == "replayed"
        assert db.execute(
            "SELECT resolution FROM approval_correction_reservations ORDER BY generation",
        ).fetchall() == [("unpublished",), (None,)]
    with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
        _finalize(store, lease)
    assert _entries(public) == before


def test_rejection_replays_but_new_request_checks_repaired_parent(tmp_path):
    store, _, public, initial, request, candidate, _, lease = _recovered(tmp_path)
    path = public / "run.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET meta=meta || ' '")
    rejected = _finalize(store, lease)
    assert rejected.error_code == _META
    new_request = replace(request, request_id="ad" * 16)
    new_candidate = _correct(initial.candidate, new_request)
    with store._transaction() as db, pytest.raises(ApprovalCandidateError, match=f"^{_META}$"):
        _prepare(store, db, new_request, new_candidate)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET meta=?", (initial.candidate.metadata.decode(),))
    before = _entries(public)
    with store._transaction() as db:
        assert _prepare(store, db, request, candidate).status == "rejected"
        assert _prepare(store, db, new_request, new_candidate).status == "recorded"
        assert _audits(db) == [(lease.run, lease.audit_event_id, lease.attempt_id, _META)]
    assert _finalize(store, lease) == rejected
    assert _entries(public) == before


@pytest.mark.parametrize("state", ["published", "rejected"])
def test_concurrent_correction_finalization_replays_one_result(tmp_path, state):
    store, _, public, _, _, candidate, _, lease = _recovered(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        if state == "published":
            _publish(db, candidate)
        else:
            db.execute("UPDATE public_reports SET meta=meta || ' '")
    before = _entries(public)
    gate = Barrier(2)

    def finalize(_):
        gate.wait(timeout=5)
        return _finalize(store, lease)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(finalize, range(2))
    assert first == second and first.state == state
    with store._transaction() as db:
        assert len(_audits(db)) == int(state == "rejected")
    assert _entries(public) == before


@pytest.mark.parametrize("change", ["wal", "inode", "lease"])
def test_staged_correction_failure_is_rolled_back_on_unstable_confirmation(
    tmp_path, monkeypatch, change,
):
    store, private, public, _, _, _, _, lease = _recovered(tmp_path)
    path = public / "run.sqlite3"
    before = _entries(private.parent)
    commit = reservations._record_correction_resolution
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            writer.execute("UPDATE public_reports SET meta=meta || ' '")
        if change == "inode":
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

        def stage_then_invalidate(*args):
            commit(*args)
            if change == "wal":
                with writer:
                    writer.execute("UPDATE archive SET ended_at='other-commit'")
            elif change == "inode":
                path.rename(public / "parked")
                path.write_bytes((public / "parked").read_bytes())

        monkeypatch.setattr(reservations, "_record_correction_resolution", stage_then_invalidate)
        if change == "inode":
            assert _finalize(store, lease).state == "unconfirmed"
        elif change == "wal":
            with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                _finalize(store, lease)
        else:
            ticks = iter((lease.reserved_ns, lease.expires_ns))
            with pytest.raises(TrafficStoreBusy, match="lease expired"):
                _finalize(store, lease, ticks.__next__)
    assert _entries(private.parent) == before


def test_another_takeover_fences_an_older_finalizer(tmp_path):
    store, private, public, _, _, _, old, lease = _recovered(tmp_path)
    with store._transaction() as db:
        renewed = _take(
            db, lease, key="next", process="next-owner", now=lease.expires_ns,
        ).reservation
    before = _entries(private.parent), _entries(public)
    for previous in (old, lease):
        with pytest.raises(ApprovalCandidateError, match=f"^{_CONFLICT}$"):
            _finalize(store, previous)
    assert (_entries(private.parent), _entries(public)) == before
    assert _finalize(store, renewed).state == "unpublished"


@pytest.mark.parametrize("committed", [False, True], ids=["before-commit", "after-commit"])
def test_correction_finalization_process_exit_and_detached_replay(tmp_path, committed):
    store, private, public, _, _, _, _, lease = _recovered(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        db.execute("UPDATE public_reports SET meta=meta || ' '")
    before = _entries(public)
    with store._transaction() as db:
        protected = _protected(db)
    program = """
import os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_approval_correction_finalization import _finalize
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
    if "approval-workflow.sqlite3" in str(database):
        kwargs["factory"] = Interrupted
    return connect(database, *args, **kwargs)

sqlite3.connect = interrupted
_finalize(store, lease)
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public),
        lease.run, lease.request_id, "after" if committed else "before",
    ], timeout=10, check=False)
    assert child.returncode == 86
    with store._transaction() as db:
        recovered = restore_approval_correction_reservation(db, lease.run, lease.request_id)
        assert recovered.resolution == ("rejected" if committed else None)
        assert len(_audits(db)) == int(committed)
    result = _finalize(store, lease)
    assert result.state == "rejected" and result.error_code == _META
    moved = tmp_path / "restored"
    moved.mkdir(mode=0o700)
    copy = moved / private.name
    copy.touch(mode=0o600)
    copy.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "old-private")
    public.rename(tmp_path / "old-public")
    detached = ApprovalInitializationStore(moved, public)
    assert _finalize(detached, lease) == result
    with detached._transaction() as db:
        assert _audits(db) == [(lease.run, lease.audit_event_id, lease.attempt_id, _META)]
        preserved = _protected(db)
        for table, rows in protected.items():
            if table != "approval_audit":
                assert preserved[table] == rows
    assert _entries(tmp_path / "old-public") == before
