"""Saved-DB page reuse: prove freshness, isolation, admission limits and cleanup."""

import os
import shutil
import sqlite3
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from base_harness.errors import TrafficReadWait, TrafficStoreBusy
from base_harness.traffic import TrafficStore, page_snapshot


def append(writer, run, tx):
    writer.append(run_id=run, worker_run_id="worker", record={"transaction_id": tx})


def page(cache, db, run="r", offset=0):
    def query(store):
        rows = store.search(run_id=run, limit=1, offset=offset)
        return {
            "count": store.count(run_id=run),
            "id": rows[0].transaction_id,
            "has_more": store.has_after(run_id=run, after_seq=rows[0].seq),
        }

    return cache.read(run, db, query)


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    db = tmp_path / "run" / "traffic.sqlite3"
    private = tmp_path / "private"
    private.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(private))
    cache = page_snapshot.TrafficPageSnapshots()
    builds = []
    original = TrafficStore._private_wal_snapshot

    def build(store, *args):
        builds.append(store)
        return original(store, *args)

    monkeypatch.setattr(TrafficStore, "_private_wal_snapshot", build)
    with TrafficStore(db) as writer:
        for i in range(3):
            append(writer, "r", f"tx{i}")
            append(writer, "other", f"other{i}")
        yield db, private, writer, cache, builds


def require_watch(db):
    fd = page_snapshot._watch(db)
    if fd is None:
        pytest.skip("file-change monitoring unavailable on this filesystem")
    os.close(fd)


def test_warm_page_reuse_is_run_scoped_and_preserves_sources(fixture):
    db, private, _, cache, builds = fixture
    require_watch(db)
    before = {p.name: p.read_bytes() for p in db.parent.iterdir()}
    assert page(cache, db)["id"] == "tx0"
    assert page(cache, db, offset=1)["id"] == "tx1"
    assert len(builds) == 1
    assert page(cache, db, "other")["id"] == "other0"
    assert page(cache, db, "other", 1)["id"] == "other1"
    assert len(builds) == 2
    assert before == {p.name: p.read_bytes() for p in db.parent.iterdir()}
    assert len(list(private.iterdir())) == 2


def test_commit_during_warm_query_retries_and_rollback_journal_wins(fixture):
    db, _, writer, cache, builds = fixture
    require_watch(db)
    assert page(cache, db)["count"] == 3
    observed = []

    def query(store):
        count = store.count(run_id="r")
        observed.append(count)
        if len(observed) == 1:
            append(writer, "r", "new")
        return {"count": count, "has_more": True}

    assert cache.read("r", db, query)["count"] == 4
    assert observed == [3, 4] and len(builds) == 2
    journal = Path(f"{db}-journal")
    journal.write_bytes(b"unresolved fixture")
    with pytest.raises(TrafficStoreBusy) as exc:
        page(cache, db)
    assert exc.value.reason is TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
    assert journal.read_bytes() == b"unresolved fixture"


def test_checkpoint_then_same_name_database_replacement(fixture, tmp_path):
    db, _, writer, cache, _ = fixture
    require_watch(db)
    assert page(cache, db)["count"] == 3
    writer.close()
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert page(cache, db)["id"] == "tx0"
    replacement = tmp_path / "replacement.sqlite3"
    with TrafficStore(replacement) as new:
        append(new, "r", "replacement")
    os.replace(replacement, db)
    assert page(cache, db)["id"] == "replacement"
    with TrafficStore(db) as reopened:
        append(reopened, "r", "another")
        assert page(cache, db)["count"] == 2
        # Move a whole live run and install another run at the same path.
        moved = db.parent.with_name("moved")
        db.parent.rename(moved)
        db.parent.mkdir()
        shutil.copyfile(moved / db.name, db)
        assert page(cache, db)["count"] == 1


@pytest.mark.parametrize("restriction", ["bytes", "monitor"])
def test_ineligible_snapshots_read_normally_and_leave_no_private_files(
    fixture, monkeypatch, restriction
):
    db, private, _, cache, builds = fixture
    if restriction == "bytes":
        monkeypatch.setattr(page_snapshot, "_MAX_BYTES", 1)
    else:
        monkeypatch.setattr(page_snapshot, "_watch", lambda _: None)
    assert page(cache, db)["id"] == "tx0"
    assert page(cache, db, offset=1)["id"] == "tx1"
    assert len(builds) == 2 and all(store.closed for store in builds)
    assert list(private.iterdir()) == []


def test_idle_snapshot_expires_without_another_request(fixture, monkeypatch):
    db, private, _, cache, builds = fixture
    require_watch(db)
    monkeypatch.setattr(page_snapshot, "_MAX_SECONDS", 0.08)
    closed = threading.Event()
    close = TrafficStore.close

    def observed(store):
        close(store)
        if store in builds:
            closed.set()

    monkeypatch.setattr(TrafficStore, "close", observed)
    assert page(cache, db)["count"] == 3
    assert closed.wait(2)
    assert builds[0].closed and not list(private.iterdir())


def test_concurrent_pages_share_one_preparation(fixture, monkeypatch):
    db, private, _, cache, builds = fixture
    require_watch(db)
    # Signal from the follower's actual wait; release the builder while it is waiting.
    follower = threading.Event()

    class Waiting(threading.Event):
        def wait(self, timeout=None):
            follower.set()
            return super().wait(timeout)

    monkeypatch.setattr(page_snapshot, "Event", Waiting)
    original = TrafficStore._private_wal_snapshot
    entered = threading.Event()

    def build(store, *args):
        entered.set()
        assert follower.wait(2)
        return original(store, *args)

    monkeypatch.setattr(TrafficStore, "_private_wal_snapshot", build)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(page, cache, db)
        assert entered.wait(2)
        second = pool.submit(page, cache, db, "r", 1)
        assert (first.result()["id"], second.result()["id"]) == ("tx0", "tx1")
    assert len(builds) == 1 and len(list(private.iterdir())) == 1


def test_missing_private_wal_rebuilds_from_authoritative_source(fixture):
    db, private, _, cache, builds = fixture
    require_watch(db)
    assert page(cache, db)["count"] == 3
    (wal,) = private.glob("*/traffic.sqlite3-wal")
    wal.unlink()
    assert page(cache, db, offset=1)["id"] == "tx1"
    assert len(builds) == 2


def test_expired_active_lease_stays_open_and_counts_toward_limit(fixture, monkeypatch):
    db, private, _, cache, builds = fixture
    require_watch(db)
    monkeypatch.setattr(page_snapshot, "_MAX_ENTRIES", 1)
    timers = []

    class ManualTimer:
        def __init__(self, delay, fn, args):
            self.fire = lambda: fn(*args)

        def start(self):
            timers.append(self)

        def cancel(self):
            pass

    monkeypatch.setattr(page_snapshot, "Timer", ManualTimer)
    assert page(cache, db)["id"] == "tx0"
    owner = builds[0]

    def active(reader):
        assert reader is not owner
        timers[0].fire()
        assert not owner.closed
        assert page(cache, db, "other")["id"] == "other0"
        assert len(builds) == 2 and builds[1].closed
        assert reader.count(run_id="r") == 3
        return {"has_more": False}

    cache.read("r", db, active)
    assert owner.closed and not list(private.iterdir())


def test_source_watch_rejects_commit_even_if_stat_key_looks_unchanged(fixture, monkeypatch):
    db, _, writer, cache, builds = fixture
    require_watch(db)
    assert page(cache, db)["count"] == 3
    original = page_snapshot._identity
    initial = original(db)
    monkeypatch.setattr(
        page_snapshot, "_identity", lambda path: initial if path == db else original(path)
    )
    append(writer, "r", "next")
    assert page(cache, db)["count"] == 4
    assert len(builds) == 2


def test_follower_can_finish_if_builder_stalls(fixture, monkeypatch):
    db, _, _, cache, builds = fixture
    entered, release = threading.Event(), threading.Event()
    original = TrafficStore._private_wal_snapshot

    def build(store, *args):
        if not entered.is_set():
            entered.set()
            assert release.wait(3)
        return original(store, *args)

    monkeypatch.setattr(TrafficStore, "_private_wal_snapshot", build)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(page, cache, db)
        try:
            assert entered.wait(2)
            follower = pool.submit(page, cache, db, "r", 1)
            assert follower.result(timeout=2)["id"] == "tx1"
        finally:
            release.set()
        assert first.result()["id"] == "tx0"
    assert len(builds) == 2


def test_unavailable_private_reader_retries_the_same_query_on_a_fresh_copy(fixture, monkeypatch):
    db, _, _, cache, builds = fixture
    require_watch(db)
    assert page(cache, db)["id"] == "tx0"

    def locked():
        raise TrafficStoreBusy("synthetic private reader lock")

    monkeypatch.setattr(builds[0], "private_reader", locked)
    assert page(cache, db, offset=1) == {"id": "tx1", "count": 3, "has_more": True}
    assert len(builds) == 2 and builds[0].closed


def test_total_private_byte_budget_includes_both_runs(fixture, monkeypatch):
    db, private, _, cache, builds = fixture
    require_watch(db)
    assert page(cache, db)["id"] == "tx0"
    retained = sum(p.stat().st_size for p in private.glob("*/*"))
    monkeypatch.setattr(page_snapshot, "_MAX_BYTES", retained + 4096)
    assert page(cache, db, "other")["id"] == "other0"
    assert builds[1].closed and not builds[0].closed
    assert sum(p.stat().st_size for p in private.glob("*/*")) == retained
    assert page(cache, db, offset=1)["id"] == "tx1" and len(builds) == 2


def test_warm_copy_cannot_mask_sustained_source_changes(fixture, monkeypatch):
    db, private, writer, cache, _ = fixture
    require_watch(db)
    assert page(cache, db)["count"] == 3
    committed = []

    def commit():
        tx = f"overlap-{len(committed)}"
        append(writer, "r", tx)
        committed.append(tx)

    original = TrafficStore._copy_snapshot_file

    def overlapping(source, target, size, deadline):
        original(source, target, size, deadline)
        if source.name.endswith("-wal"):
            commit()

    def query(reader):
        count = reader.count(run_id="r")
        commit()
        return {"count": count, "has_more": True}

    with monkeypatch.context() as patch:
        patch.setattr(TrafficStore, "_copy_snapshot_file", staticmethod(overlapping))
        with pytest.raises(TrafficStoreBusy) as exc:
            cache.read("r", db, query)
    assert exc.value.reason is TrafficReadWait.SNAPSHOT_UNAVAILABLE
    assert not list(private.iterdir())
    assert len(committed) >= 2
    assert page(cache, db)["count"] == 3 + len(committed)
