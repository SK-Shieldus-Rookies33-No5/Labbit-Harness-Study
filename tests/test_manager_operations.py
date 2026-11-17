"""Post-run operation isolation and resource cleanup contracts."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event

import pytest

from base_harness.engine.manager import RunManager
from base_harness.errors import EngineError
from base_harness.types import (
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
        assert [e.seq for e in manager.get_events("one").events] == [1, 2]
        assert all(e.event == "report_updated" for e in manager.get_events("one").events)
        assert (tmp_path / "one" / "engine.events.jsonl").read_text().count("report_updated") == 2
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
