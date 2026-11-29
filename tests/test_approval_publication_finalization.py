import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier

import pytest
from test_approval_candidate import _entries, _fixture, _sha
from test_approval_publication_confirmation import (
    _META,
    _PROJECTION,
    _alter_blob,
    _confirm,
    _confirmation_layout,
    _publish,
)
from test_approval_publication_reservation import _EXPIRES, _take_over

from base_harness import approval_publication_reservation as reservations
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_candidate_store import restore_initial_approval_candidate
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    InitialPublicationRequest,
    finalize_initial_approval_publication,
    reserve_initial_approval_publication,
    restore_initial_publication_reservation,
)
from base_harness.errors import TrafficStoreBusy


def _finalize(store, lease, clock=lambda: _EXPIRES):
    return finalize_initial_approval_publication(
        store, lease, process_id="process-2", boot_id="boot-1", clock_ns=clock,
    )


def _request(lease, *, key=None):
    return InitialPublicationRequest(
        run=lease.run, request_key=key or lease.request_key, preparation_id=lease.preparation_id,
        decision_id=lease.decision_id, process_id="new-process", boot_id="new-boot",
    )


def _protected_rows(db, run):
    return (
        restore_initial_approval_candidate(db, run),
        db.execute("SELECT * FROM approval_runs").fetchall(),
        db.execute("SELECT * FROM approval_audit WHERE attempt_id IS NULL").fetchall(),
        db.execute("SELECT * FROM approval_candidate_failures").fetchall(),
        db.execute("SELECT * FROM approval_db_operations").fetchall(),
    )


def _prepare_outcome(public, candidate, outcome):
    if outcome == "unpublished":
        return
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
        if outcome == "rejected":
            _alter_blob(db, "json", candidate.json_blob + b" ")


@pytest.mark.parametrize("corrected", [False, True])
def test_initial_finalization_replays_and_blocks_new_reservations(tmp_path, corrected):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    # Upgrade the genuine v7 schema without changing the existing recovered lease.
    with closing(sqlite3.connect(private)) as db, db:
        db.execute("DROP INDEX approval_publication_audit_binding")
        db.execute("ALTER TABLE approval_publication_reservations DROP COLUMN resolution")
        db.execute("DROP INDEX approval_one_published_initial")
        db.execute("ALTER TABLE approval_publication_reservations DROP COLUMN published")
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=7")
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
        if corrected:
            _publish(db, _fixture(corrected=True))
    with store._transaction() as db:
        registration_event, = db.execute(
            "SELECT registration_event_id FROM approval_runs",
        ).fetchone()
        db.execute("INSERT INTO approval_audit(run,event_id,code) VALUES (?,?,'prior')", (
            lease.run, registration_event,
        ))
        db.execute("INSERT INTO approval_candidate_failures VALUES (?,?,?,?)", (
            lease.run, _sha(b"prior-preparation"), "prior-event", _META,
        ))
        before = _protected_rows(db, lease.run)
    raw_public = _entries(public)
    result = _finalize(store, lease)
    assert result.state == "published" and result.error_code is None
    assert result.reservation == replace(
        lease, state="resolved", requires_confirmation=False, published=True,
    )
    assert _finalize(store, lease, lambda: lease.expires_ns) == result
    assert _finalize(store, result.reservation, lambda: lease.expires_ns) == result
    with store._transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone() == (14,)
        assert _protected_rows(db, lease.run) == before
        assert reserve_initial_approval_publication(
            db, _request(lease), clock_ns=lambda: lease.expires_ns,
        ).reservation == result.reservation
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            reserve_initial_approval_publication(
                db, _request(lease, key="new-reservation"), clock_ns=lambda: lease.expires_ns,
            )
        assert db.execute(
            "SELECT generation,state,published FROM approval_publication_reservations",
        ).fetchall() == [(lease.generation, "resolved", 1)]
    assert _entries(public) == raw_public


@pytest.mark.parametrize(("case", "state", "code"), [
    ("unpublished", "unpublished", None),
    ("metadata", "rejected", _META),
    ("other", "rejected", "publication_conflict"),
    ("projection", "rejected", _PROJECTION),
    ("markdown", "rejected", "publication_markdown_invalid"),
])
def test_initial_finalization_records_stable_non_success(tmp_path, case, state, code):
    store, candidate, _, public, _, lease = _confirmation_layout(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        if case != "unpublished":
            _publish(db, _fixture(cutoff=4) if case in ("other", "markdown") else candidate)
        if case == "metadata":
            _alter_blob(db, "json", candidate.json_blob + b" ")
        if case == "projection":
            db.execute("DELETE FROM traffic_entries")
        if case == "markdown":
            _alter_blob(db, "markdown", b"# damaged")
    with store._transaction() as db:
        before = _protected_rows(db, lease.run)
    public_before = _entries(public)
    result = _finalize(store, lease)
    assert (result.state, result.error_code) == (state, code)
    assert result.reservation == replace(
        lease, state="resolved", requires_confirmation=False, resolution=state, failure_code=code,
    )
    assert _finalize(store, lease, lambda: lease.expires_ns) == result
    with store._transaction() as db:
        assert _attempt_audit(db) == ([(lease.run, lease.audit_event_id, lease.attempt_id, code)]
                                      if code else [])
        assert _protected_rows(db, lease.run) == before
        assert reserve_initial_approval_publication(
            db, _request(lease), clock_ns=lambda: _EXPIRES,
        ).status == state
        request = _request(lease, key="new")
        if code:
            with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
                reserve_initial_approval_publication(db, request, clock_ns=lambda: _EXPIRES)
        else:
            retry = reserve_initial_approval_publication(db, request, clock_ns=lambda: _EXPIRES)
            assert retry.status == "recorded"
            new = retry.reservation
            assert new.generation == lease.generation + 1
            assert new.attempt_id != lease.attempt_id and new.audit_event_id != lease.audit_event_id
            assert (new.preparation_id, new.decision_id) == (
                lease.preparation_id, lease.decision_id,
            )
    assert _entries(public) == public_before


def _attempt_audit(db):
    return db.execute(
        "SELECT run,event_id,attempt_id,code FROM approval_audit WHERE attempt_id IS NOT NULL",
    ).fetchall()


def test_initial_finalization_upgrades_v8_audit_and_fences_unproved_resolution(tmp_path):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    with closing(sqlite3.connect(private)) as db, db:
        db.execute("DROP TABLE approval_audit")
        db.execute("DROP INDEX approval_publication_audit_binding")
        db.execute("ALTER TABLE approval_publication_reservations DROP COLUMN resolution")
        db.execute("""CREATE TABLE approval_audit (
            run TEXT NOT NULL, event_id TEXT NOT NULL, code TEXT NOT NULL,
            PRIMARY KEY (run, event_id),
            FOREIGN KEY (run, event_id) REFERENCES approval_db_operations(run, event_id)
        ) STRICT""")
        event, = db.execute("SELECT registration_event_id FROM approval_runs").fetchone()
        db.execute("INSERT INTO approval_audit VALUES (?,?,?)", (lease.run, event, _PROJECTION))
        db.execute("DROP TABLE approval_correction_request_audit")
        db.execute("DROP TABLE approval_correction_recoveries")
        db.execute("DROP TABLE approval_correction_reservations")
        db.execute("DROP TABLE approval_corrections")
        db.execute("PRAGMA user_version=8")
    _prepare_outcome(public, candidate, "rejected")
    assert _finalize(store, lease).error_code == _META
    with store._transaction() as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute(
            "SELECT event_id,code,attempt_id FROM approval_audit ORDER BY rowid",
        ).fetchall() == [
            (event, _PROJECTION, None), (lease.audit_event_id, _META, lease.attempt_id),
        ]
        # A status from before result tracking cannot establish non-publication.
        db.execute("UPDATE approval_publication_reservations SET resolution=NULL")
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            reserve_initial_approval_publication(
                db, _request(lease, key="new"), clock_ns=lambda: _EXPIRES,
            )


@pytest.mark.parametrize("previous_code", [None, _META, _PROJECTION])
def test_initial_finalization_preserves_existing_attempt_audit(tmp_path, previous_code):
    store, candidate, _, public, _, lease = _confirmation_layout(tmp_path)
    state = "unpublished" if previous_code is None else "rejected"
    _prepare_outcome(public, candidate, state)
    audit = lease.run, lease.audit_event_id, lease.attempt_id, previous_code or _PROJECTION
    with store._transaction() as db:
        db.execute(
            "INSERT INTO approval_audit(run,event_id,attempt_id,code) VALUES (?,?,?,?)", audit,
        )
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO approval_audit(run,event_id,attempt_id,code) VALUES (?,?,?,?)",
                (lease.run, "other-event", lease.attempt_id, _META),
            )
    before = _entries(public)
    if previous_code == _PROJECTION:
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            _finalize(store, lease)
        expected = lease
    else:
        result = _finalize(store, lease)
        assert result.state == state
        expected = result.reservation
    with store._transaction() as db:
        assert _attempt_audit(db) == [audit]
        assert restore_initial_publication_reservation(db, lease.run, lease.request_key) == expected
    assert _entries(public) == before


@pytest.mark.parametrize("state", ["unpublished", "rejected"])
@pytest.mark.parametrize("when", ["after-observation", "during-finalization"])
def test_stale_non_success_cannot_override_current_publication(tmp_path, monkeypatch, state, when):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    _prepare_outcome(public, candidate, state)
    before_private = _entries(private.parent)
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            # Keep WAL/SHM names present before the check. The competing commit
            # appends frames to this WAL without changing the original DB.
            ended_at, = writer.execute("SELECT ended_at FROM archive").fetchone()
            writer.execute("UPDATE archive SET ended_at='warm'")
            writer.execute("UPDATE archive SET ended_at=?", (ended_at,))

        def publish_fixed():
            with writer:
                if state == "unpublished":
                    _publish(writer, candidate)
                else:
                    _alter_blob(writer, "json", candidate.json_blob)

        if when == "after-observation":
            assert _confirm(store, lease).state == state
            publish_fixed()
        else:
            record = reservations._record_publication_resolution

            def stage_then_publish(db, current, observed, code):
                assert observed == state
                record(db, current, observed, code)
                publish_fixed()

            monkeypatch.setattr(reservations, "_record_publication_resolution", stage_then_publish)
            with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                _finalize(store, lease)
            assert _entries(private.parent) == before_private
        before_public = _entries(public)
        assert _finalize(store, lease).state == "published"
        assert _entries(public) == before_public
    with store._transaction() as db:
        assert _attempt_audit(db) == []


@pytest.mark.parametrize("state", ["unpublished", "rejected"])
def test_initial_non_success_leaves_expired_or_missing_public_unresolved(tmp_path, state):
    store, candidate, private, public, prior, lease = _confirmation_layout(tmp_path)
    _prepare_outcome(public, candidate, state)
    before = _entries(private.parent), _entries(public)
    times = iter((_EXPIRES, lease.expires_ns))
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _finalize(store, lease, times.__next__)
    with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
        _finalize(store, prior)
    assert (_entries(private.parent), _entries(public)) == before
    path = public / "run.sqlite3"
    path.rename(public / "parked")
    public_before = _entries(public)
    result = _finalize(store, lease)
    assert (result.state, result.error_code, result.reservation) == ("rejected", _PROJECTION, lease)
    assert (_entries(private.parent), _entries(public)) == (before[0], public_before)


def test_initial_non_success_private_busy_allows_same_attempt_retry(tmp_path, monkeypatch):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    _prepare_outcome(public, candidate, "rejected")
    before = _entries(private.parent), _entries(public)
    connect = sqlite3.connect
    with closing(connect(private)) as competing:
        competing.execute("BEGIN IMMEDIATE")
        with monkeypatch.context() as patch:
            patch.setattr(
                sqlite3, "connect", lambda *args, **kwargs: connect(*args, timeout=0, **kwargs),
            )
            with pytest.raises(sqlite3.OperationalError, match="database is locked"):
                _finalize(store, lease)
        competing.rollback()
    assert (_entries(private.parent), _entries(public)) == before
    assert _finalize(store, lease).error_code == _META
    assert _entries(public) == before[1]


def test_initial_finalization_checks_current_owner_and_expiry_before_commit(tmp_path):
    store, candidate, private, public, prior, lease = _confirmation_layout(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as db, db:
        _publish(db, candidate)
    before = _entries(private.parent), _entries(public)
    for stale, owner, boot in (
        (prior, "process-1", "boot-1"),
        (lease, "other-process", "boot-1"),
        (lease, "process-2", "other-boot"),
        (replace(lease, audit_event_id="other"), "process-2", "boot-1"),
    ):
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            finalize_initial_approval_publication(
                store, stale, process_id=owner, boot_id=boot, clock_ns=lambda: _EXPIRES,
            )
    times = iter((_EXPIRES, lease.expires_ns))
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _finalize(store, lease, times.__next__)
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _finalize(store, lease, lambda: lease.expires_ns)
    assert (_entries(private.parent), _entries(public)) == before
    with store._transaction() as db:
        renewed = _take_over(
            db, lease, key="next", process="process-3", now=lease.expires_ns,
        ).reservation
    resolved = finalize_initial_approval_publication(
        store, renewed, process_id="process-3", boot_id="boot-1",
        clock_ns=lambda: lease.expires_ns,
    )
    assert resolved.state == "published"
    assert resolved.reservation.generation == renewed.generation
    assert _entries(public) == before[1]


@pytest.mark.parametrize("change", ["wal", "inode"])
def test_initial_finalization_rolls_back_success_when_public_snapshot_changes(
    tmp_path, monkeypatch, change,
):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    path = public / "run.sqlite3"
    record = reservations._record_publication_success
    changed = []
    before = _entries(private.parent)
    with closing(sqlite3.connect(path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            _publish(writer, candidate)
        if change == "inode":
            # Checkpoint the fixture so the new file is a coherent detached copy.
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

        def stage_then_change(db, current):
            record(db, current)
            if change == "wal":
                with writer:
                    _alter_blob(writer, "json", candidate.json_blob + b" ")
            else:
                copy = path.read_bytes()
                path.rename(public / "replaced.sqlite3")
                path.write_bytes(copy)
            changed.append(_entries(public))

        monkeypatch.setattr(reservations, "_record_publication_success", stage_then_change)
        if change == "wal":
            with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                _finalize(store, lease)
        else:
            result = _finalize(store, lease)
            assert (result.state, result.error_code) == ("rejected", _PROJECTION)
        assert _entries(public) == changed[0]
    assert _entries(private.parent) == before


@pytest.mark.parametrize("state", ["published", "unpublished", "rejected"])
def test_initial_finalization_serializes_and_replays_from_detached_private_db(tmp_path, state):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    _prepare_outcome(public, candidate, state)
    before = _entries(public)
    gate = Barrier(2)

    def finalize(_):
        gate.wait(timeout=5)
        return _finalize(store, lease)

    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(finalize, range(2)))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0].state == state
    assert _entries(public) == before

    detached = tmp_path / "restored-private"
    detached.mkdir(mode=0o700)
    restored = detached / private.name
    restored.touch(mode=0o600)
    restored.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "parked-private")
    parked = tmp_path / "parked-public"
    public.rename(parked)
    restored_store = ApprovalInitializationStore(detached, public)
    frozen = _entries(detached)
    assert _finalize(restored_store, lease) == outcomes[0]
    with restored_store._transaction() as db:
        record = restore_initial_publication_reservation(db, lease.run, lease.request_key)
        assert record == outcomes[0].reservation
        assert restore_initial_approval_candidate(db, lease.run).candidate == candidate
        assert _attempt_audit(db) == ([(lease.run, lease.audit_event_id, lease.attempt_id, _META)]
                                      if state == "rejected" else [])
        if state != "unpublished":
            with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
                reserve_initial_approval_publication(
                    db, _request(lease, key="new-after-restore"), clock_ns=lambda: _EXPIRES,
                )
    assert _entries(detached) == frozen
    assert _entries(parked) == before


@pytest.mark.parametrize(
    "committed", [False, True], ids=["before-commit", "after-commit"],
)
@pytest.mark.parametrize("state", ["published", "unpublished", "rejected"])
def test_initial_finalization_process_exit_and_retry(tmp_path, committed, state):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    _prepare_outcome(public, candidate, state)
    before = _entries(public)
    with store._transaction() as db:
        protected = _protected_rows(db, lease.run)
    program = """
import os, sqlite3, sys
from pathlib import Path
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    finalize_initial_approval_publication, restore_initial_publication_reservation,
)
store = ApprovalInitializationStore(Path(sys.argv[1]), Path(sys.argv[2]))
with store._transaction() as db:
    expected = restore_initial_publication_reservation(db, sys.argv[3], 'request-1')

class Interrupted(sqlite3.Connection):
    def __exit__(self, kind, value, traceback):
        if kind is not None:
            return super().__exit__(kind, value, traceback)
        if sys.argv[4] == 'after':
            super().__exit__(kind, value, traceback)
        os._exit(86)

connect = sqlite3.connect
sqlite3.connect = lambda *args, **kwargs: connect(*args, factory=Interrupted, **kwargs)
finalize_initial_approval_publication(
    store, expected, process_id=expected.process_id, boot_id=expected.boot_id,
    clock_ns=lambda: expected.reserved_ns,
)
"""
    child = subprocess.run([
        sys.executable, "-c", program, os.fspath(private.parent), os.fspath(public), lease.run,
        "after" if committed else "before",
    ], check=False, timeout=10)
    assert child.returncode == 86
    with store._transaction() as db:
        recovered = restore_initial_publication_reservation(db, lease.run, lease.request_key)
        assert recovered.requires_confirmation != committed
        assert recovered.published == (committed and state == "published")
        assert recovered.resolution == (state if committed and state != "published" else None)
        audit = (
            [(lease.run, lease.audit_event_id, lease.attempt_id, _META)]
            if state == "rejected" else []
        )
        assert _attempt_audit(db) == (audit if committed else [])
        assert _protected_rows(db, lease.run) == protected
    replay = _finalize(store, lease)
    assert replay.state == state
    if committed:
        assert replay.reservation == recovered
    with store._transaction() as db:
        assert db.execute("SELECT count(*) FROM approval_publication_reservations"
                          ).fetchone() == (1,)
        assert _protected_rows(db, lease.run) == protected
        assert _attempt_audit(db) == audit
    assert _entries(public) == before
