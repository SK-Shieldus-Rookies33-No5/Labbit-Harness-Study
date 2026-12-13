"""Post-run operation isolation and resource cleanup contracts."""
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from types import SimpleNamespace

import pytest

from base_harness import run_lock
from base_harness.engine.manager import RunManager
from base_harness.errors import EngineError
from base_harness.run_db import RunDB
from base_harness.types import (
    EngineEvent,
    EngineRunResult,
    EngineStopReason,
    EvidenceSnapshot,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
)


class FinishedEngine:
    def run(self, spec, *, run_id, **kwargs):
        return EngineRunResult(
            run_id=run_id, objective=spec, status=RunLifecycleStatus.COMPLETED,
            stop_reason=EngineStopReason.PLANNER_COMPLETED,
            state=ExplorationState(run_id=run_id),
        )


@pytest.mark.parametrize("case", ["cancel", "publication_error", "submit_error", "running"])
def test_writer_released_once_after_final_write(tmp_path, monkeypatch, case):
    if run_lock.fcntl is None:
        pytest.skip("requires flock")
    entered, release = Event(), Event()
    releases = []
    original = run_lock.RunLock.release

    def record(lock):
        releases.append(lock.run_dir.name)
        original(lock)

    def fail(*args, **kwargs):
        raise RuntimeError("injected failure")

    def factory(*args):
        entered.set()
        assert release.wait(5)
        return FinishedEngine()

    monkeypatch.setattr(run_lock.RunLock, "release", record)
    manager = RunManager(factory, out_dir=tmp_path, max_concurrent_runs=1)
    try:
        manager.start_run("busy", run_id="busy", background=True)
        assert entered.wait(5)
        target = "busy" if case == "running" else "second"
        if case == "submit_error":
            monkeypatch.setattr(manager._pool, "submit", fail)
            with pytest.raises(RuntimeError, match="injected"):
                manager.start_run("second", run_id=target, background=True)
            assert [s.run_id for s in manager.list_runs()] == ["busy"]
            assert not (tmp_path / target / "run.sqlite3").exists()
        else:
            if case != "running":
                manager.start_run("second", run_id=target, background=True)
            if case == "publication_error":
                with monkeypatch.context() as mp:
                    mp.setattr(manager, "_publish_summary", fail)
                    with pytest.raises(RuntimeError, match="injected"):
                        manager.cancel_run(target)
                assert manager.wait(target, timeout_s=1).status is RunLifecycleStatus.FAILED
            else:
                manager.cancel_run(target)
                if case == "running":
                    assert releases == []
                    release.set()
                snap = manager.wait(target, timeout_s=2)
                assert snap.status is RunLifecycleStatus.CANCELLED
                assert (snap.steps_used, snap.tool_calls_used, snap.round_index) == (0, 0, 0)
        assert releases == [target]
        subprocess.run([
            sys.executable, "-c",
            "import fcntl, sys; f = open(sys.argv[1]); "
            "fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)",
            str(tmp_path / target / ".run.lock"),
        ], check=True, timeout=5)
    finally:
        release.set()
        manager.shutdown()
    assert releases.count(target) == 1


@pytest.mark.parametrize("rollback", [True, False])
def test_failed_run_cursor_tracks_committed_events(tmp_path, monkeypatch, rollback):
    class Broken:
        def run(self, spec, *, run_id, on_event, **kwargs):
            on_event(EngineEvent(1, "now", run_id, "engine_run_started"))
            raise RuntimeError("engine failed")

    manager = RunManager(lambda *_: Broken(), out_dir=tmp_path)
    if rollback:
        def unavailable(*args, **kwargs):
            raise OSError("summary failed")

        monkeypatch.setattr(manager, "_publish_summary", unavailable)
    try:
        snap = manager.start_run("task", run_id="job")
        assert snap.status is RunLifecycleStatus.FAILED
        assert snap.last_event_seq == (1 if rollback else 2)
        assert bool(manager._require("job").finished_event) is not rollback
        rows = RunDB(tmp_path / "job" / "run.sqlite3").events("job")
        assert [e["seq"] for e in rows] == ([1] if rollback else [1, 2])
        assert sum(e["event"] == "engine_run_finished" for e in rows) == int(not rollback)
    finally:
        manager.shutdown()


@pytest.mark.parametrize("background", [False, True])
def test_shutdown_from_execution_owner_does_not_join_itself(tmp_path, background):
    def factory(*args):
        manager.shutdown()
        return FinishedEngine()

    manager = RunManager(factory, out_dir=tmp_path)
    try:
        manager.start_run("self", run_id="self", background=background)
        assert manager.wait("self", timeout_s=3).status is RunLifecycleStatus.COMPLETED
    finally:
        manager.shutdown()


def test_updates_serialized_and_reflected_in_snapshots_events(tmp_path):
    def update(result, directory, **options):
        snap = EvidenceSnapshot(
            snapshot_id=f"snapshot-{len(result.evidence_snapshots)}", run_id=result.run_id,
            intent_id="intent", worker_run_id="worker", call_id="call", transaction_id="tx",
            finding_check="headers", finding_target="http://localhost/",
        )
        return replace(result, evidence_snapshots=(*result.evidence_snapshots, snap))

    manager = RunManager(lambda *_: FinishedEngine(), out_dir=tmp_path, update_report=update)
    try:
        manager.run(ObjectiveSpec("test"), run_id="one")
        manager.run(ObjectiveSpec("other"), run_id="two")
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda _: manager.update_report("one"), range(2)))
        assert manager.get_snapshot("one").evidence_snapshots_count == 2
        assert manager.get_snapshot("two").evidence_snapshots_count == 0
        events = manager.get_events("one").events
        assert [e.seq for e in events] == [1, 2, 3]
        assert [e.event for e in events] == [
            "engine_run_finished", "report_updated", "report_updated"
        ]
        assert [e["event"] for e in manager.archive("one").events("one")].count(
            "report_updated"
        ) == 2
    finally:
        manager.shutdown()


def test_identity_change_rejected_and_cleanup_on_failure(tmp_path):
    cleaned = []
    manager = RunManager(
        lambda *_: FinishedEngine(), out_dir=tmp_path,
        update_report=lambda result, *_: replace(result, run_id="foreign"),
        on_run_cleanup=lambda path: cleaned.append(path),
    )
    try:
        manager.run("test", run_id="one")
        with pytest.raises(EngineError, match="identity"):
            manager.update_report("one")
        assert manager.get_result("one").run_id == "one"
        assert cleaned == [tmp_path / "one"]
        for bad in ("../outside", "/absolute", "", "a/b"):
            with pytest.raises(ValueError):
                manager.start_run("test", run_id=bad)
    finally:
        manager.shutdown()
    failed = RunManager(
        lambda *_: (_ for _ in ()).throw(RuntimeError("factory failed")),
        out_dir=tmp_path, on_run_cleanup=lambda path: cleaned.append(path),
    )
    try:
        assert failed.run("test", run_id="bad").status is RunLifecycleStatus.FAILED
        assert cleaned[-1] == tmp_path / "bad"
    finally:
        failed.shutdown()


def test_active_run_cannot_update_and_cleanup_precedes_wait(tmp_path):
    release = Event()
    entered = Event()
    cleaned = Event()

    class WaitingEngine(FinishedEngine):
        def run(self, *args, **kwargs):
            entered.set()
            assert release.wait(5)
            return super().run(*args, **kwargs)

    manager = RunManager(
        lambda *_: WaitingEngine(), out_dir=tmp_path,
        update_report=lambda result, *_: result, on_run_cleanup=lambda _: cleaned.set(),
    )
    try:
        manager.start_run("test", run_id="one", background=True)
        assert entered.wait(5)
        with pytest.raises(EngineError, match="settled"):
            manager.update_report("one")
        release.set()
        manager.wait("one", timeout_s=5)
        assert cleaned.is_set()
    finally:
        release.set()
        manager.shutdown()


class _Revision:
    def __init__(self, result, number=1):
        self.result = result
        self.revision = number
        self.added_snapshots = tuple(
            SimpleNamespace(snapshot_id=f"s{i}") for i in range(60)
        )
        self.issues = ("careful",)
        self.vulnerability_outcomes = (
            SimpleNamespace(
                vulnerability_id="v1", status="bound", accepted_count=1, rejected_count=2,
                detail="Bearer secret-token-XYZ",
            ),
        )


def test_operation_methods_return_result_and_own_revision(tmp_path):
    counter = iter(range(1, 10))
    manager = RunManager(
        lambda *_: FinishedEngine(), out_dir=tmp_path,
        update_report=lambda result, *_, **o: _Revision(result, next(counter)),
        revalidate=lambda result, *_, **o: result,
    )
    try:
        manager.run("test", run_id="one")
        first = manager.update_report_operation("one")
        second = manager.update_report_operation("one")
        assert isinstance(first.result, EngineRunResult)
        assert (first.revision.revision, second.revision.revision) == (1, 2)
        assert first.revision is not manager.get_report_revision("one")  # deep copies
        assert manager.get_report_revision("one").revision == 2
        plain = manager.revalidate_run_operation("one")
        assert plain.revision is None and isinstance(plain.result, EngineRunResult)
        assert isinstance(manager.update_report("one"), EngineRunResult)
        assert isinstance(manager.revalidate_run("one"), EngineRunResult)
    finally:
        manager.shutdown()


def test_revision_result_is_unwrapped_recorded_and_summarised_in_event(tmp_path):
    manager = RunManager(
        lambda *_: FinishedEngine(), out_dir=tmp_path,
        update_report=lambda result, *_: _Revision(result, 3),
        report_history=lambda run_id, path: {"run_id": run_id, "dir": path.name},
    )
    try:
        manager.run("test", run_id="one")
        assert manager.get_report_revision("one") is None
        returned = manager.update_report("one")
        assert isinstance(returned, EngineRunResult)
        rev = manager.get_report_revision("one")
        assert rev.revision == 3
        event = manager.get_events("one").events[-1]
        assert event.event == "report_updated"
        assert event.data["revision"] == 3
        assert len(event.data["added_snapshot_ids"]) == 50
        assert list(event.data["vulnerability_outcomes"]) == [
            {"vulnerability_id": "v1", "status": "bound", "accepted_count": 1, "rejected_count": 2}
        ]
        assert event.data["issues_count"] == 1
        assert manager.get_report_history("one") == {"run_id": "one", "dir": "one"}
    finally:
        manager.shutdown()


def test_unsupported_callback_return_and_missing_history_callback(tmp_path):
    manager = RunManager(
        lambda *_: FinishedEngine(), out_dir=tmp_path, update_report=lambda *_: object()
    )
    try:
        manager.run("test", run_id="one")
        with pytest.raises(EngineError, match="unsupported"):
            manager.update_report("one")
        with pytest.raises(NotImplementedError):
            manager.get_report_history("one")
    finally:
        manager.shutdown()


def test_search_traffic_by_vulnerability_derives_scope(tmp_path):
    seen = []
    vuln = SimpleNamespace(
        vulnerability_id="v1", intent_id="i1", worker_run_id="w1",
        finding=SimpleNamespace(target="http://x/a"),
    )

    class VulnEngine(FinishedEngine):
        def run(self, spec, *, run_id, **kwargs):
            return replace(super().run(spec, run_id=run_id), vulnerabilities=(vuln,))

    manager = RunManager(
        lambda *_: VulnEngine(), out_dir=tmp_path,
        search_traffic=lambda run_id, path, **f: seen.append((run_id, f)) or (),
    )
    try:
        manager.run("test", run_id="one")
        manager.search_traffic("one", vulnerability_id="v1", limit=5)
        assert seen[-1] == (
            "one",
            {"limit": 5, "intent_id": "i1", "worker_run_id": "w1", "target": "http://x/a"},
        )
        with pytest.raises(EngineError, match="unknown vulnerability_id"):
            manager.search_traffic("one", vulnerability_id="zzz")
        with pytest.raises(ValueError):
            manager.search_traffic("one", vulnerability_id="v1", intent_id="i2")
    finally:
        manager.shutdown()


def test_private_engine_setup_is_single_run_memory_only_and_failure_is_redacted(tmp_path):
    secret = "abcDEF0123456789"
    observed = []
    manager = RunManager(lambda *_: FinishedEngine(), out_dir=tmp_path)
    try:
        manager.start_run(
            "one", run_id="one",
            engine_setup=lambda engine: observed.append(engine),
        )
        manager.start_run("two", run_id="two")
        assert len(observed) == 1
        assert manager._runs["one"].engine_setup is None
        assert manager._runs["two"].engine_setup is None

        def fail_setup(_engine):
            raise RuntimeError(f"secret={secret}")

        failed = manager.start_run("failed", run_id="failed", engine_setup=fail_setup)
        assert failed.status is RunLifecycleStatus.FAILED
        assert failed.error == "private engine setup failed"
        assert manager._runs["failed"].engine_setup is None
        for run_id in ("one", "two", "failed"):
            assert secret.encode() not in (tmp_path / run_id / "run.sqlite3").read_bytes()
    finally:
        manager.shutdown()


def test_queued_cancel_discards_private_engine_setup(tmp_path):
    started = Event()
    release = Event()
    invoked = []

    class WaitingEngine(FinishedEngine):
        def run(self, *args, **kwargs):
            started.set()
            assert release.wait(5)
            return super().run(*args, **kwargs)

    manager = RunManager(
        lambda *_: WaitingEngine(), out_dir=tmp_path, max_concurrent_runs=1
    )
    try:
        manager.start_run("first", run_id="first", background=True)
        assert started.wait(5)
        manager.start_run(
            "queued", run_id="queued", background=True,
            engine_setup=lambda engine: invoked.append(engine),
        )
        cancelled = manager.cancel_run("queued")
        assert cancelled.status is RunLifecycleStatus.CANCELLED
        assert manager._runs["queued"].engine_setup is None
        release.set()
        manager.wait("first", timeout_s=5)
        assert invoked == []
    finally:
        release.set()
        manager.shutdown()


def test_factory_failure_discards_private_engine_setup(tmp_path):
    def fail_factory(_spec, _run_dir):
        raise RuntimeError("factory failed")

    manager = RunManager(fail_factory, out_dir=tmp_path)
    try:
        result = manager.start_run(
            "test", run_id="factory-error", engine_setup=lambda _engine: None
        )
        assert result.status is RunLifecycleStatus.FAILED
        assert manager._runs["factory-error"].engine_setup is None
    finally:
        manager.shutdown()
