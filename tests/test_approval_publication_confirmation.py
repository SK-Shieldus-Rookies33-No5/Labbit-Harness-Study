import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier, Event

import pytest
from test_approval_candidate import _entries, _fixture, _sha
from test_approval_publication_reservation import (
    _EXPIRES,
    _assert_preserved,
    _recovery_layout,
    _take_over,
)

from base_harness import approval_initialization as initialization
from base_harness.approval_candidate import ApprovalCandidateError
from base_harness.approval_initialization import ApprovalInitializationStore
from base_harness.approval_publication_reservation import (
    confirm_initial_approval_publication,
    restore_initial_publication_reservation,
)
from base_harness.errors import TrafficStoreBusy

_META = "publication_metadata_invalid"
_PROJECTION = "publication_projection_mismatch"


def _confirmation_layout(tmp_path):
    store, _, candidate, private_path, public, first = _recovery_layout(tmp_path)
    with store._transaction() as db:
        current = _take_over(db, first).reservation
    return store, candidate, private_path, public, first, current


def _confirm(store, lease, clock=lambda: _EXPIRES, *, process="process-2", boot="boot-1"):
    return confirm_initial_approval_publication(
        store, lease, process_id=process, boot_id=boot, clock_ns=clock,
    )


def _put_report(db, candidate):
    db.execute("INSERT INTO public_reports VALUES (?,?,?,?)", (
        candidate.revision, candidate.metadata.decode(),
        candidate.json_blob, candidate.markdown_blob,
    ))


def _put_decision(db, candidate):
    db.execute("INSERT INTO decisions VALUES (?,?,?,?)", (
        candidate.decision_id, candidate.run, candidate.parent_id, candidate.decision_body.decode(),
    ))


def _put_traffic(db, candidate):
    for row in candidate.traffic_rows:
        db.execute(
            "INSERT INTO traffic_entries "
            "(run_id,intent_id,transaction_id,worker_run_id,source,created_at,method,url,"
            "status_code,record_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (row.run_id, row.intent_id, row.transaction_id, row.worker_run_id, row.source,
             row.created_at, row.method, row.url, row.status_code, row.record_json.decode()),
        )


def _publish(db, candidate):
    _put_report(db, candidate)
    _put_decision(db, candidate)
    db.execute("UPDATE runs SET current=?,cutoff=?", (candidate.decision_id, candidate.cutoff))
    db.execute("UPDATE archive SET head=?,ended_at='fixed-end'", (candidate.revision,))
    if candidate.revision == 0:
        _put_traffic(db, candidate)


def _alter_blob(db, column, value):
    db.execute(
        f"UPDATE public_reports SET {column}=?,meta=json_set(meta,?,?) WHERE revision=0",
        (value, f"$.{column}_sha256", _sha(value)),
    )


@pytest.mark.parametrize(("case", "state", "code"), [
    ("empty", "unpublished", None), ("match", "matching_publication", None),
    ("corrected", "matching_publication", None),
    ("orphan_report", "rejected", _META), ("orphan_decision", "rejected", _PROJECTION),
    ("orphan_traffic", "rejected", _PROJECTION), ("both_orphans", "rejected", _META),
    ("different", "rejected", "publication_conflict"),
    ("different_bad_markdown", "rejected", "publication_markdown_invalid"),
    ("metadata_bytes", "rejected", _META), ("json_bytes", "rejected", _META),
    ("markdown_bytes", "rejected", _META), ("compound", "rejected", _META),
    ("decision_bytes", "rejected", _PROJECTION), ("cutoff", "rejected", _PROJECTION),
    ("traffic_bytes", "rejected", _PROJECTION), ("traffic_column", "rejected", _PROJECTION),
])
def test_publication_confirmation_matches_immutable_candidate(tmp_path, case, state, code):
    store, fixed, private, public, _, lease = _confirmation_layout(tmp_path)
    path = public / "run.sqlite3"
    with closing(sqlite3.connect(path)) as writer, writer:
        if case in ("orphan_report", "both_orphans"):
            _put_report(writer, fixed)
        if case in ("orphan_decision", "both_orphans"):
            _put_decision(writer, fixed)
        if case == "orphan_traffic":
            _put_traffic(writer, fixed)
        if case != "empty" and not case.startswith("orphan") and case != "both_orphans":
            supplied = _fixture(cutoff=4) if case.startswith("different") else fixed
            _publish(writer, supplied)
            if case == "corrected":
                _publish(writer, _fixture(corrected=True))
            elif case in ("metadata_bytes", "compound"):
                writer.execute("UPDATE public_reports SET meta=json_set(meta,'$.note','other')")
                if case == "compound":
                    writer.execute("DELETE FROM decisions")
            elif case == "json_bytes":
                _alter_blob(writer, "json", supplied.json_blob + b" ")
            elif case == "markdown_bytes":
                _alter_blob(writer, "markdown", supplied.markdown_blob + b" ")
            elif case == "different_bad_markdown":
                _alter_blob(writer, "markdown", b"missing anchors")
            elif case == "decision_bytes":
                writer.execute("UPDATE decisions SET body=body || ' '")
            elif case == "cutoff":
                writer.execute("UPDATE runs SET cutoff=cutoff+1")
            elif case == "traffic_bytes":
                writer.execute("UPDATE traffic_entries SET record_json=record_json || ' '")
            elif case == "traffic_column":
                writer.execute("UPDATE traffic_entries SET created_at='other timestamp'")

    before = _entries(private.parent), _entries(public)
    observed = _confirm(store, lease)
    assert (observed.state, observed.error_code, observed.reservation) == (state, code, lease)
    assert _confirm(store, lease) == observed
    assert (_entries(private.parent), _entries(public)) == before
    with store._transaction() as db:
        assert restore_initial_publication_reservation(db, lease.run, lease.request_key) == lease
        _assert_preserved(db, lease.run, fixed)


def test_publication_confirmation_requires_current_unexpired_recovery_lease(tmp_path):
    store, _, private, public, first, lease = _confirmation_layout(tmp_path)
    before = _entries(private.parent), _entries(public)
    for expected, owner, boot in (
        (first, "process-1", "boot-1"), (lease, "wrong-process", "boot-1"),
        (lease, "process-2", "new-boot"),
    ):
        with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
            _confirm(store, expected, process=owner, boot=boot)
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _confirm(store, lease, lambda: lease.expires_ns)
    times = iter((_EXPIRES, lease.expires_ns))
    with pytest.raises(TrafficStoreBusy, match="lease expired"):
        _confirm(store, lease, times.__next__)
    assert (_entries(private.parent), _entries(public)) == before
    with store._transaction() as db:
        newer = _take_over(
            db, lease, key="second-recovery", process="process-3", now=lease.expires_ns,
        ).reservation
    with pytest.raises(ApprovalCandidateError, match="^publication_conflict$"):
        _confirm(store, lease)
    assert _confirm(store, newer, lambda: lease.expires_ns, process="process-3").state == (
        "unpublished"
    )


def test_publication_confirmation_wal_change_invalidates_snapshot(tmp_path, monkeypatch):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    before = _entries(private.parent)
    real_copy = initialization.copy_wal_snapshot
    stable = []
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        with writer:
            _publish(writer, candidate)
            _alter_blob(writer, "json", candidate.json_blob + b" ")

        def repair_after_copy(*args):
            snapshot = real_copy(*args)
            with writer:
                writer.execute("UPDATE public_reports SET json=?,meta=?", (
                    candidate.json_blob, candidate.metadata,
                ))
            stable.append(_entries(public))
            return snapshot

        with monkeypatch.context() as patch:
            patch.setattr(initialization, "copy_wal_snapshot", repair_after_copy)
            with pytest.raises(TrafficStoreBusy, match="public WAL changed"):
                _confirm(store, lease)
        assert _entries(public) == stable[0]
        assert _confirm(store, lease).state == "matching_publication"
        assert _entries(public) == stable[0]
    assert _entries(private.parent) == before


def test_publication_confirmation_does_not_return_expired_result_during_takeover(
    tmp_path, monkeypatch,
):
    store, candidate, _, public, _, lease = _confirmation_layout(tmp_path)
    with closing(sqlite3.connect(public / "run.sqlite3")) as writer, writer:
        _publish(writer, candidate)
    before = _entries(public)
    observing = Event()
    competitor_ready = Event()
    checked = initialization._validate_committed_baseline

    def observe(*args, **kwargs):
        observing.set()
        assert competitor_ready.wait(timeout=5)
        return checked(*args, **kwargs)

    def competitor():
        assert observing.wait(timeout=5)
        competitor_ready.set()
        with store._transaction() as db:
            return _take_over(
                db, lease, key="competitor", process="process-3", now=lease.expires_ns,
            ).reservation

    times = iter((_EXPIRES, lease.expires_ns))
    monkeypatch.setattr(initialization, "_validate_committed_baseline", observe)
    with ThreadPoolExecutor(max_workers=2) as workers:
        next_owner = workers.submit(competitor)
        with pytest.raises(TrafficStoreBusy, match="lease expired"):
            _confirm(store, lease, times.__next__)
        newer = next_owner.result(timeout=5)
    assert newer.generation == lease.generation + 1
    assert (newer.attempt_id, newer.audit_event_id) == (lease.attempt_id, lease.audit_event_id)
    assert _confirm(store, newer, lambda: lease.expires_ns, process="process-3").state == (
        "matching_publication"
    )
    assert _entries(public) == before


def test_publication_confirmation_concurrent_retries_and_detached_restore(tmp_path):
    store, candidate, private, public, _, lease = _confirmation_layout(tmp_path)
    path = public / "run.sqlite3"
    with closing(sqlite3.connect(path)) as writer, writer:
        _publish(writer, candidate)
    before = _entries(public)
    gate = Barrier(2)

    def inspect(_):
        gate.wait(timeout=5)
        return _confirm(store, lease)

    with ThreadPoolExecutor(max_workers=2) as workers:
        observations = list(workers.map(inspect, range(2)))
    assert observations[0] == observations[1]
    assert observations[0].state == "matching_publication"

    restored = tmp_path / "restored-private"
    restored.mkdir(mode=0o700)
    backup = restored / private.name
    backup.touch(mode=0o600)
    backup.write_bytes(private.read_bytes())
    private.parent.rename(tmp_path / "parked-private")
    restored_store = ApprovalInitializationStore(restored, public)
    frozen = _entries(restored)
    assert _confirm(restored_store, lease) == observations[0]
    assert _entries(restored) == frozen
    assert _entries(public) == before

    detached = tmp_path / "detached.sqlite3"
    detached.write_bytes(path.read_bytes())
    path.rename(public / "parked.sqlite3")
    with closing(sqlite3.connect(detached.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("BEGIN")
        catalog = set(db.execute("SELECT type,name,sql FROM main.sqlite_schema"))
        assert initialization._validate_committed_baseline(
            db, catalog, candidate.run, candidate.criteria, candidate.criteria_hash,
            defer_published=True, candidate=candidate,
        ) == "published_validation_required"
    path.write_bytes(detached.read_bytes())
    replacement = _entries(public)
    rejected = _confirm(restored_store, lease)
    assert (rejected.state, rejected.error_code) == ("rejected", _PROJECTION)
    assert _entries(public) == replacement
    assert _entries(restored) == frozen
