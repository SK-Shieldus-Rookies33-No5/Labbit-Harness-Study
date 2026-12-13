"""ENH-06 crash recovery, end to end on real SQLite and a real process kill.

Contracts protected here (RFC docs/engineering/enh06-sqlite-checkpoint-rfc.md, revision 5):
- A bound run keeps a private round store while it runs and removes it at loop exit, recording
  `checkpoint_closed{loop_exit}` (3.5); an unbound run gets no store (4.1, `unbound_source`).
- A process killed with SIGKILL in round 2 is continued from its round-1 commit in a new process:
  the burned round is recorded `interrupted`, `run_recovered` is appended once, the store is
  removed at admission, coverage is marked `resumed`, and a second recovery is refused (5.3).
- Every refusal row reached here (5.4) leaves the run directory byte-for-byte unchanged, and the
  untouched twin of the same crash is still admitted (AT-24).
- Before admission no SQLite connection opens the store or a sidecar-bearing archive in place;
  a sidecar-free archive is opened immutable and read-only (AT-29).
- A late secret matching a stored text latches the close and scrubs the store (3.4), and a close
  that is recorded nowhere stops a run that would otherwise complete (3.5, loop-exit check).

Scripted models only: no provider and no target is contacted. This is not a live-provider
validation.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Event

import pytest

from base_harness import private_files, run_checkpoint, run_lock
from base_harness.engine import recovery
from base_harness.engine.checkpoint import RecoveryRefused
from base_harness.errors import EngineError, RunStateConflict
from base_harness.run_checkpoint import STORE_NAME, CheckpointWriter
from base_harness.run_db import RunDB
from base_harness.types import Criteria, RunLifecycleStatus
from tests import enh06_scenario as scenario

pytestmark = pytest.mark.skipif(
    not private_files.platform_supported(), reason="needs Linux /proc/self/fd and flock"
)

RUN = scenario.RUN_ID


def _events(run_dir: Path) -> list[tuple[int, str, dict]]:
    with closing(sqlite3.connect(run_dir / "run.sqlite3")) as db:
        rows = db.execute("SELECT seq, event, body FROM public_events ORDER BY seq").fetchall()
    return [(seq, name, json.loads(body)) for seq, name, body in rows]


def _tree(root: Path) -> dict[str, tuple[int, str]]:
    """Every file under a run directory: mode and content digest."""
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            out[str(path.relative_to(root))] = (
                path.stat().st_mode, hashlib.sha256(path.read_bytes()).hexdigest()
            )
    return out


def _manager(root: Path, **kwargs):
    harness = scenario.build_harness(root, **kwargs)
    return harness, harness.create_manager()


# --------------------------------------------------------------------------- crashed run
@pytest.fixture(scope="module")
def crashed(tmp_path_factory) -> Path:
    """One real crash: the child is SIGKILLed while round 2's intent is in flight."""
    root = tmp_path_factory.mktemp("crashed")
    script = Path(scenario.__file__)
    proc = subprocess.Popen(
        [sys.executable, str(script), str(root)],
        cwd=Path(__file__).resolve().parents[1],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 90
        while not (root / "marker").exists():
            assert proc.poll() is None, "child ended before the crash point"
            assert time.monotonic() < deadline, "child never reached the crash point"
            time.sleep(0.05)
        time.sleep(0.2)  # let the in-flight worker events land
    finally:
        proc.kill()
        proc.wait(30)
    assert proc.returncode == -9
    assert (root / RUN / "private" / STORE_NAME).exists()
    return root


@pytest.fixture
def twin(crashed: Path, tmp_path: Path) -> Path:
    """A private copy of the crashed tree (modes kept); tests may change or recover it."""
    root = tmp_path / "out"
    root.mkdir()
    shutil.copytree(crashed / RUN, root / RUN, symlinks=True)
    return root


# --------------------------------------------------------------------------- normal runs
def test_bound_run_writes_round_store_and_removes_it_at_loop_exit(tmp_path: Path) -> None:
    harness, manager = _manager(tmp_path)
    seen: list[int] = []
    original = CheckpointWriter.commit_round

    def spy(self, round_index, export, *, first=False):
        result = original(self, round_index, export, first=first)
        seen.append(self.head_generation)
        assert (tmp_path / RUN / "private" / STORE_NAME).exists()
        return result

    try:
        CheckpointWriter.commit_round = spy
        snapshot = manager.start_run(scenario.spec(), run_id=RUN, recovery_binding=scenario.BINDING)
    finally:
        CheckpointWriter.commit_round = original
        manager.shutdown()
        harness.close()
    assert snapshot.status is RunLifecycleStatus.COMPLETED
    # Round commits at the top of rounds 1..3 plus a dispatch generation before each wave.
    assert seen == [1, 3, 5]
    names = [name for _s, name, _b in _events(tmp_path / RUN)]
    closed = [b for _s, n, b in _events(tmp_path / RUN) if n == "checkpoint_closed"]
    assert [c["data"]["reason"] for c in closed] == ["loop_exit"]
    assert names.index("checkpoint_closed") < names.index("engine_run_finished")
    assert sorted(p.name for p in (tmp_path / RUN / "private").iterdir()) == ["checkpoint.log"]
    assert stat_mode(tmp_path / RUN / "private") == 0o700


def stat_mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_unbound_run_has_no_store_and_no_witness(tmp_path: Path) -> None:
    harness, manager = _manager(tmp_path)
    try:
        snapshot = manager.start_run(scenario.spec(), run_id=RUN)
        status = manager.recovery_status(RUN)
    finally:
        manager.shutdown()
        harness.close()
    assert snapshot.status is RunLifecycleStatus.COMPLETED
    assert status == {"store": "none", "reason": "unbound_source", "recovered": False}
    assert not (tmp_path / RUN / "private").exists()
    assert "checkpoint_closed" not in [n for _s, n, _b in _events(tmp_path / RUN)]
    # The manager owns the liveness lock and released it after the last archive write.
    assert run_lock.probe(tmp_path / RUN) == "terminated"


# --------------------------------------------------------------------------- recovery
@pytest.mark.parametrize("failure", ["shutdown", "submit"])
def test_refused_recovery_retains_checkpoint_for_retry(twin, monkeypatch, failure):
    harness, manager = _manager(twin)
    before = _tree(twin / RUN)
    preflight = recovery.preflight
    checked, proceed = Event(), Event()

    def stop_after_check(*args):
        result = preflight(*args)
        checked.set()
        assert proceed.wait(5)
        return result

    def refuse(*args):
        raise RuntimeError("submit refused")

    try:
        with monkeypatch.context() as mp, ThreadPoolExecutor(1) as pool:
            mp.setattr(recovery, "preflight", stop_after_check)
            if failure == "submit":
                mp.setattr(manager._pool, "submit", refuse)
            future = pool.submit(
                manager.recover_run, RUN, scenario.spec(), scenario.BINDING, background=True
            )
            assert checked.wait(5)
            if failure == "shutdown":
                manager.shutdown()
            proceed.set()
            with pytest.raises(EngineError if failure == "shutdown" else RuntimeError):
                future.result(5)
        assert _tree(twin / RUN) == before
        assert run_lock.probe(twin / RUN) == "terminated"
        assert manager.list_runs() == ()
    finally:
        manager.shutdown()
        harness.close()
    harness, manager = _manager(twin)
    try:
        snap = manager.recover_run(RUN, scenario.spec(), scenario.BINDING)
        assert snap.status is RunLifecycleStatus.COMPLETED
    finally:
        manager.shutdown()
        harness.close()


def test_post_commit_fault_is_a_terminal_failure_not_a_rejected_recovery(twin, monkeypatch):
    harness, manager = _manager(twin)
    admit = manager._admit

    def fail_after_commit(*args):
        admit(*args)
        raise RuntimeError("post-commit fault")

    monkeypatch.setattr(manager, "_admit", fail_after_commit)
    try:
        manager.recover_run(RUN, scenario.spec(), scenario.BINDING, background=True)
        snap = manager.wait(RUN, timeout_s=5)
        assert snap.status is RunLifecycleStatus.FAILED
        assert [name for _, name, _ in _events(twin / RUN)][-2:] == [
            "run_recovered", "engine_run_finished",
        ]
        assert run_lock.probe(twin / RUN) == "terminated"
    finally:
        manager.shutdown()
        harness.close()


@pytest.mark.parametrize("order", ["mount", "reserved", "recovered"])
def test_archive_and_recovery_share_one_identity(twin, monkeypatch, order):
    other = twin.parent / "other"
    harness, writer = _manager(other, model=scenario.Model(last_continue_round=0))
    try:
        for name in (RUN, "separate"):
            writer.start_run("copy", run_id=name)
        copy_report = writer.read_public_report(RUN)
    finally:
        writer.shutdown()
        harness.close()
    copy_path = other / RUN / "run.sqlite3"
    harness, manager = _manager(twin)
    try:
        manager.mount_archive(other / "separate" / "run.sqlite3")
        if order == "mount":
            before = _tree(twin / RUN)
            manager.mount_archive(copy_path)
            with pytest.raises(RecoveryRefused, match="run_active"):
                manager.recover_run(RUN, scenario.spec(), scenario.BINDING)
            assert _tree(twin / RUN) == before
        elif order == "reserved":
            admit = manager._admit
            committed, proceed = Event(), Event()

            def hold(*args):
                plan = admit(*args)
                committed.set()
                assert proceed.wait(5)
                return plan

            monkeypatch.setattr(manager, "_admit", hold)
            with ThreadPoolExecutor(2) as pool:
                future = pool.submit(
                    manager.recover_run, RUN, scenario.spec(), scenario.BINDING, background=True
                )
                try:
                    assert committed.wait(5)
                    with pytest.raises(EngineError):
                        manager.mount_archive(copy_path)
                    manager.shutdown(wait=False)
                finally:
                    proceed.set()
                future.result(5)
                manager.wait(RUN, timeout_s=5)
        else:
            manager.recover_run(RUN, scenario.spec(), scenario.BINDING)
            with pytest.raises(EngineError):
                manager.mount_archive(copy_path)
        assert sorted(s.run_id for s in manager.list_runs()) == sorted([RUN, "separate"])
        assert manager.get_snapshot(RUN).objective.objective == (
            "copy" if order == "mount" else scenario.spec().objective
        )
        names = [e.event for e in manager.get_events(RUN).events]
        assert names.count("run_recovered") == int(order != "mount")
        assert names.count("engine_run_finished") == 1
        assert (manager.read_public_report(RUN) == copy_report) == (order == "mount")
    finally:
        manager.shutdown()
        harness.close()


def test_queued_recovery_cancel_keeps_prior_work_and_report(twin):
    class NoModel(scenario.Model):
        calls = 0

        def complete(self, messages, tools):
            self.calls += 1
            raise AssertionError("cancelled recovery called the model")

    model = NoModel()
    harness = scenario.build_harness(twin, model=model)
    manager = harness.create_manager(max_concurrent_runs=1)
    release = Event()
    manager._pool.submit(release.wait, 10)
    try:
        queued = manager.recover_run(RUN, scenario.spec(), scenario.BINDING, background=True)
        snap = manager.cancel_run(RUN)
        assert queued.status is RunLifecycleStatus.QUEUED
        assert snap.status is RunLifecycleStatus.CANCELLED
        assert manager.wait(RUN, timeout_s=2) == snap
        assert model.calls == 0
        result = manager.get_result(RUN)
        # Round 1 committed (3, 1). Round 2's dispatch reserved (8, 16) for w2.
        assert (snap.round_index, snap.steps_used, snap.tool_calls_used) == (2, 11, 17)
        reports = {
            fmt: manager.read_public_report(RUN, fmt, revision=0) for fmt in ("json", "markdown")
        }
    finally:
        release.set()
        manager.shutdown()
        harness.close()
    detached = RunDB(shutil.copyfile(twin / RUN / "run.sqlite3", twin.parent / "copy.db"))
    for fmt, expected in reports.items():
        assert detached.report(RUN, fmt, revision=0) == expected
    for record in (result, detached.result(RUN, revision=0)):
        assert record.status is RunLifecycleStatus.CANCELLED
        state = record.state
        assert (state.round_index, state.steps_used, state.tool_calls_used) == (2, 11, 17)
        assert [(s.intent_id, s.evidence_ids) for s in state.summaries] == [("w1", ("c1",))]
        assert [(w.intent_id, w.reason) for w in state.incomplete_work] == [("w2", "interrupted")]


@pytest.mark.parametrize("recover", [False, True])
def test_shutdown_waits_for_synchronous_owner_and_cleanup(twin, monkeypatch, recover):
    entered, proceed, waiting = Event(), Event(), Event()
    early_close = []
    harness, manager = _manager(twin)
    factory, end = manager._factory, manager._end_checkpoint
    name = RUN if recover else "sync"

    def engine_for(spec, path):
        engine = factory(spec, path)
        if path.name != name:
            return engine
        original = engine.run

        def run(*args, **kwargs):
            entered.set()
            assert proceed.wait(10)
            return original(*args, **kwargs)

        engine.run = run
        return engine

    def observe(entry):
        if entry.run_id == name and not proceed.is_set():
            early_close.append(entry.run_id)
        end(entry)

    monkeypatch.setattr(manager, "_factory", engine_for)
    monkeypatch.setattr(manager, "_end_checkpoint", observe)
    with ThreadPoolExecutor(2) as pool:
        try:
            if recover:
                future = pool.submit(manager.recover_run, RUN, scenario.spec(), scenario.BINDING)
            else:
                future = pool.submit(
                    manager.start_run, scenario.spec(), run_id=name,
                    recovery_binding=scenario.BINDING,
                )
            assert entered.wait(5)
            entry = manager._require(name)
            if not recover:
                assert entry.checkpoint is not None
            done = entry.done_event.wait

            def wait_for_owner(*args, **kwargs):
                waiting.set()
                return done(*args, **kwargs)

            monkeypatch.setattr(entry.done_event, "wait", wait_for_owner)
            manager.start_run("other", run_id="background", background=True)
            manager.shutdown(wait=False)
            shutdown = pool.submit(manager.shutdown)
            assert waiting.wait(3)
            assert not shutdown.done() and not early_close
            assert run_lock.probe(twin / name) == "live"
            proceed.set()
            shutdown.result(5)
            assert manager.wait("background", timeout_s=0).status is RunLifecycleStatus.COMPLETED
            assert entry.done_event.is_set() and run_lock.probe(twin / name) == "terminated"
            assert future.result(5).status is RunLifecycleStatus.COMPLETED
        finally:
            proceed.set()
            manager.shutdown()
            harness.close()


@pytest.mark.parametrize("paused", [False, True])
def test_resume_keyword_does_not_enable_pause(twin, monkeypatch, paused):
    entered, release = Event(), Event()
    harness, manager = _manager(twin)

    class ResumeOnly:
        checkpoint_support = object()

        def run(self, spec, *, run_id, cancel_token, settlement_store, publish_result,
                on_event, on_state, permission_window, resume):
            entered.set()
            assert release.wait(5)
            raise RuntimeError("stop")

    monkeypatch.setattr(manager, "_factory", lambda *_: ResumeOnly())
    try:
        if paused:
            _append_event(twin / RUN, "run_paused", round_index=2)
        manager.recover_run(RUN, scenario.spec(), scenario.BINDING, background=True)
        if paused:
            snap = manager.wait(RUN, timeout_s=3)
            assert snap.status is RunLifecycleStatus.FAILED and "pause" in snap.error
            assert not entered.is_set()
        else:
            assert entered.wait(3)
            with pytest.raises(RunStateConflict):
                manager.pause_run(RUN)
    finally:
        release.set()
        manager.shutdown()
        harness.close()


@pytest.mark.parametrize("prior_gap", [False, True])
def test_crashed_run_is_continued_once_from_its_last_round_commit(twin: Path, prior_gap) -> None:
    run_dir = twin / RUN
    gap = {"gap": "capture_unattested", "producer": "tool_capture", "capture_seq": 1,
           "traffic_seq": 1}
    if prior_gap:
        _append_event(run_dir, "secret_coverage_first_gap", round_index=2, data=gap)
    before = _events(run_dir)
    assert before[-1][1] != "engine_run_finished"
    assert run_lock.probe(run_dir) == "terminated"
    coverage: list = []

    class Model(scenario.Model):
        def complete(self, messages, tools):
            if "iterative exploration planner" in messages[0].content:
                coverage.append((
                    harness._store.run_secret_coverage(RUN),
                    harness._store.run_secret_coverage_gaps(RUN),
                ))
            return super().complete(messages, tools)

    model = Model()
    harness, manager = _manager(twin, model=model)
    try:
        check = manager.recovery_preflight(RUN, scenario.spec(), scenario.BINDING)
        assert check == {
            "recoverable": True, "code": "", "checkpoint_round": 1, "resume_round": 3,
            "interrupted_intents": 1, "result_lost_intents": 0, "impact": "possible",
        }
        snapshot = manager.recover_run(RUN, scenario.spec(), scenario.BINDING)
        result = manager.get_result(RUN)
    finally:
        manager.shutdown()
        harness.close()
    assert snapshot.status is RunLifecycleStatus.COMPLETED
    assert model.planner_rounds == [3]  # round 2 is burned, never planned again
    after = _events(run_dir)
    gaps = [body["data"] for _, name, body in after if name == "secret_coverage_first_gap"]
    assert len(gaps) == 1
    if prior_gap:
        assert gaps == [gap]
    else:
        assert (gaps[0]["gap"], gaps[0]["producer"]) == ("resumed", "run_recovery")
    # The archive prefix is untouched; one run_recovered follows the crashed tail.
    assert [(s, n) for s, n, _b in after[: len(before)]] == [(s, n) for s, n, _b in before]
    recovered = [b for _s, n, b in after if n == "run_recovered"]
    assert len(recovered) == 1
    data = recovered[0]["data"]
    assert data["checkpoint_round"] == 1 and data["resume_round"] == 3
    assert data["interrupted_intents"] == ["w2"] and data["result_lost_intents"] == []
    assert data["impact"] == "possible" and data["index_coverage"] == "incomplete"
    assert after[len(before)][1] == "run_recovered"
    assert "engine_run_started" not in [n for _s, n, _b in after[len(before):]]
    assert [(w.intent_id, w.reason) for w in result.state.incomplete_work] == [
        ("w2", "interrupted")
    ]
    assert result.state.round_index == 3
    # J-5: coverage is incomplete (`resumed`) before the first planner call of the new process.
    state, gaps = coverage[0]
    assert state.verified is False and state.reason == "index_gap" and "resumed" in gaps
    assert not (run_dir / "private" / STORE_NAME).exists()
    # A second recovery, from a fresh process view, is refused and changes nothing.
    tree = _tree(run_dir)
    harness2, manager2 = _manager(twin)
    try:
        again = manager2.recovery_preflight(RUN, scenario.spec(), scenario.BINDING)
        with pytest.raises(RecoveryRefused) as refused:
            manager2.recover_run(RUN, scenario.spec(), scenario.BINDING)
    finally:
        manager2.shutdown()
        harness2.close()
    assert again["code"] == "run_settled"
    assert refused.value.code == "run_settled"
    assert _tree(run_dir) == tree


def _append_event(run_dir: Path, name: str, *, round_index: int, data: dict | None = None) -> None:
    with closing(sqlite3.connect(run_dir / "run.sqlite3")) as db, db:
        (seq,) = db.execute("SELECT max(seq) FROM public_events").fetchone()
        body = {
            "seq": seq + 1, "ts": "2026-12-12T00:00:00+00:00", "run_id": RUN, "event": name,
            "round_index": round_index, "intent_id": "", "worker_run_id": "", "data": data or {},
        }
        db.execute(
            "INSERT INTO public_events VALUES(?,?,?,?)", (seq + 1, "", name, json.dumps(body))
        )


def _corrupt_store(run_dir: Path) -> None:
    path = run_dir / "private" / STORE_NAME
    data = bytearray(path.read_bytes())
    data[len(data) // 2 + 100] ^= 0xFF
    path.write_bytes(bytes(data))


def _hold_lock(run_dir: Path):
    fd = os.open(run_dir / ".run.lock", os.O_RDWR)
    import fcntl

    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


REFUSALS = {
    "run_ownership_unverifiable": lambda d: (d / ".run.lock").unlink(),
    "path_untrusted": lambda d: os.chmod(d / "private", 0o755),
    "archive_journal_present": lambda d: (d / "run.sqlite3-journal").write_bytes(b""),
    "run_settled": lambda d: _append_event(d, "engine_run_finished", round_index=2),
    "finalization_started": lambda d: _append_event(d, "final_synthesis", round_index=2),
    "checkpoint_closed": lambda d: _append_event(
        d, "checkpoint_closed", round_index=2, data={"reason": "late_secret"}
    ),
    "recovery_limit_reached": lambda d: _append_event(d, "run_recovered", round_index=0),
    "cancel_pending": lambda d: _append_event(d, "cancel_requested", round_index=2),
    "checkpoint_missing": lambda d: (d / "private" / STORE_NAME).unlink(),
    "checkpoint_corrupt": _corrupt_store,
    "tail_spans_rounds": lambda d: _append_event(d, "planner_round_started", round_index=3),
    "tail_state_published": lambda d: _append_event(d, "vulnerability_recorded", round_index=2),
    "tail_unclassified": lambda d: _append_event(d, "engine_run_started", round_index=2),
}


@pytest.mark.parametrize("code", sorted(REFUSALS))
def test_refusal_rows_leave_the_tree_unchanged(twin: Path, code: str) -> None:
    run_dir = twin / RUN
    REFUSALS[code](run_dir)
    tree = _tree(run_dir)
    harness, manager = _manager(twin)
    try:
        check = manager.recovery_preflight(RUN, scenario.spec(), scenario.BINDING)
        with pytest.raises(RecoveryRefused) as refused:
            manager.recover_run(RUN, scenario.spec(), scenario.BINDING)
    finally:
        manager.shutdown()
        harness.close()
    assert check == {"recoverable": False, "code": code}
    assert refused.value.code == code
    assert _tree(run_dir) == tree


@pytest.mark.parametrize("name", [STORE_NAME, run_checkpoint.JOURNAL_NAME])
@pytest.mark.parametrize("fault", ["mode", "hardlink", "symlink"])
def test_untrusted_checkpoint_files_refused_before_copy(twin, name, fault):
    directory = twin / RUN / "private"
    path = directory / name
    path.touch(mode=0o600)
    if fault == "mode":
        path.chmod(0o644)
    elif fault == "hardlink":
        os.link(path, directory / "alias")
    else:
        path.rename(directory / "original")
        path.symlink_to("original")
    tree = _tree(twin / RUN)
    harness, manager = _manager(twin)
    try:
        assert manager.recovery_preflight(RUN, scenario.spec(), scenario.BINDING) == {
            "recoverable": False, "code": "path_untrusted",
        }
        with pytest.raises(RecoveryRefused) as refused:
            manager.recover_run(RUN, scenario.spec(), scenario.BINDING)
        assert refused.value.code == "path_untrusted"
    finally:
        manager.shutdown()
        harness.close()
    assert _tree(twin / RUN) == tree


def test_live_writer_is_refused_as_run_active(twin: Path) -> None:
    run_dir = twin / RUN
    fd = _hold_lock(run_dir)
    try:
        tree = _tree(run_dir)
        harness, manager = _manager(twin)
        try:
            with pytest.raises(RecoveryRefused) as refused:
                manager.recover_run(RUN, scenario.spec(), scenario.BINDING)
        finally:
            manager.shutdown()
            harness.close()
    finally:
        os.close(fd)
    assert refused.value.code == "run_active"
    assert _tree(run_dir) == tree


def _binding_variants():
    other_criteria = Criteria.parse({"rules": [{
        "artifact": "evidence_inventory", "kind": "csv", "required": True,
        "allow_empty": False, "columns": ["snapshot_id"], "producer": "evidence_inventory",
    }]})
    return {
        "checkpoint_spec_mismatch": dict(binding="0" * 64),
        "checkpoint_spec_mismatch_shape": dict(spec=scenario.spec(max_rounds=6)),
        "checkpoint_criteria_mismatch": dict(
            spec=dataclasses.replace(scenario.spec(), criteria=other_criteria)
        ),
        "checkpoint_compat_mismatch": dict(describe=lambda d: (d[0] + b" ", d[1], d[2])),
        "recovery_config_unavailable": dict(describe=lambda d: (d[0], d[1], "provider_unset")),
    }


@pytest.mark.parametrize("case", sorted(_binding_variants()))
def test_binding_rows_refuse_without_writing(twin: Path, case: str) -> None:
    variant = _binding_variants()[case]
    run_dir = twin / RUN
    tree = _tree(run_dir)
    harness, manager = _manager(twin)
    if "describe" in variant:
        real = manager._describe_engine
        manager._describe_engine = lambda spec: variant["describe"](real(spec))
    try:
        with pytest.raises(RecoveryRefused) as refused:
            manager.recover_run(
                RUN, variant.get("spec", scenario.spec()), variant.get("binding", scenario.BINDING)
            )
    finally:
        manager.shutdown()
        harness.close()
    assert refused.value.code == case.removesuffix("_shape")
    assert _tree(run_dir) == tree


def test_no_in_place_sqlite_on_store_or_sidecar_archive_before_admission(twin: Path) -> None:
    run_dir = twin / RUN
    sidecars = [n for n in recovery.ARCHIVE_SIDECARS if (run_dir / n).exists()]
    recovery.connections.clear()
    harness, manager = _manager(twin)
    try:
        check = manager.recovery_preflight(RUN, scenario.spec(), scenario.BINDING)
    finally:
        manager.shutdown()
        harness.close()
    assert check["recoverable"] is True
    targets = list(recovery.connections)
    assert targets, "the preflight read nothing"
    for target, uri in targets:
        assert STORE_NAME not in target or str(run_dir) not in target
        assert "/private/" not in target
        if uri:
            assert target.endswith("?mode=ro&immutable=1")
            assert not sidecars, "a sidecar-bearing archive must be copied, not opened"
        else:
            assert str(twin) not in target  # scratch copies only
    # The sidecar-free variant: checkpoint the archive so no -wal/-shm remain.
    with closing(sqlite3.connect(run_dir / "run.sqlite3")) as db:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for name in recovery.ARCHIVE_SIDECARS:
        (run_dir / name).unlink(missing_ok=True)
    recovery.connections.clear()
    harness, manager = _manager(twin)
    try:
        assert manager.recovery_preflight(RUN, scenario.spec(), scenario.BINDING)["recoverable"]
    finally:
        manager.shutdown()
        harness.close()
    archive_opens = [t for t, uri in recovery.connections if uri]
    assert len(archive_opens) == 1 and archive_opens[0].endswith("?mode=ro&immutable=1")


# --------------------------------------------------------------------------- closes
def test_late_secret_latches_close_and_scrubs_store(tmp_path: Path) -> None:
    holder: dict = {}

    def probe(_args, _ctx) -> str:
        holder["calls"] = holder.get("calls", 0) + 1
        if holder["calls"] == 2:
            # A value the round-1 commit already stored (the intent text) becomes a secret.
            holder["harness"]._store.register_run_secrets(RUN, "Explore w1")
            deadline = time.monotonic() + 5
            while (tmp_path / RUN / "private" / STORE_NAME).exists():
                assert time.monotonic() < deadline, "closer thread never scrubbed the store"
                time.sleep(0.01)
        return "probe ok"

    harness = scenario.build_harness(tmp_path, probe=probe)
    holder["harness"] = harness
    manager = harness.create_manager()
    try:
        snapshot = manager.start_run(scenario.spec(), run_id=RUN, recovery_binding=scenario.BINDING)
    finally:
        manager.shutdown()
        harness.close()
    assert snapshot.status is RunLifecycleStatus.COMPLETED
    events = _events(tmp_path / RUN)
    closed = [b["data"]["reason"] for _s, n, b in events if n == "checkpoint_closed"]
    assert closed == ["late_secret"]
    log = (tmp_path / RUN / "private" / "checkpoint.log").read_text()
    assert "closed reason=late_secret" in log and "Explore" not in log


@pytest.mark.parametrize("in_loop", [True, False], ids=["boundary", "loop-exit-d5"])
def test_close_recorded_nowhere_cancels_a_run_that_would_complete(
    tmp_path, monkeypatch, in_loop
) -> None:
    def fail() -> None:
        raise OSError("injected")

    monkeypatch.setitem(private_files._FAULTS, "checkpoint_empty_commit", fail)
    monkeypatch.setitem(private_files._FAULTS, "checkpoint_unlink", fail)
    monkeypatch.setattr(CheckpointWriter, "_witness", lambda self, reason: False)
    holder: dict = {}

    def probe(_args, _ctx) -> str:
        holder["calls"] = holder.get("calls", 0) + 1
        holder["writer"] = holder["manager"]._runs[RUN].checkpoint
        if in_loop and holder["calls"] == 1:
            holder["writer"].close(run_checkpoint.CloseReason.WRITE_FAILED)
        return "probe ok"

    harness = scenario.build_harness(tmp_path, probe=probe)
    manager = harness.create_manager()
    holder["manager"] = manager
    try:
        snapshot = manager.start_run(scenario.spec(), run_id=RUN, recovery_binding=scenario.BINDING)
    finally:
        monkeypatch.undo()
        manager.shutdown()
        harness.close()
    if not in_loop:
        assert holder["writer"].reason is run_checkpoint.CloseReason.LOOP_EXIT
    assert snapshot.status is RunLifecycleStatus.CANCELLED
    events = _events(tmp_path / RUN)
    cancels = [b for _s, n, b in events if n == "cancel_requested"]
    assert cancels and "checkpoint_close_unrecorded" in json.dumps(cancels[0])
    assert "final_synthesis" not in [n for _s, n, _b in events]


def _rewrite_generations(root, change):
    """Build a self-consistently hashed history, so semantic checks must reject it."""
    with closing(sqlite3.connect(root / RUN / "private" / STORE_NAME)) as db, db:
        db.row_factory = sqlite3.Row
        previous = ""
        for row in db.execute("SELECT * FROM generations ORDER BY generation").fetchall():
            record = dict(row)
            body = json.loads(record["body"])
            change(record, body)
            record.update(body=run_checkpoint.canonical(body), prev_sha256=previous)
            previous = record["row_sha256"] = run_checkpoint.generation_row_digest(record)
            db.execute(
                "UPDATE generations SET body=:body,traffic_seq=:traffic_seq,"
                "events_sha256=:events_sha256,items_sha256=:items_sha256,"
                "prev_sha256=:prev_sha256,row_sha256=:row_sha256 WHERE generation=:generation",
                record,
            )
        db.execute("UPDATE checkpoint_meta SET head_sha256=?", (previous,))


def _inspect_crash(root, code=None):
    before = _tree(root / RUN)
    harness, manager = _manager(root)
    try:
        check = manager.recovery_preflight(RUN, scenario.spec(), scenario.BINDING)
        if code:
            assert check == {"recoverable": False, "code": code}
        else:
            assert check["recoverable"] is True, check
        return check
    finally:
        manager.shutdown()
        harness.close()
        assert _tree(root / RUN) == before


@pytest.mark.parametrize("fault", [
    "backwards", "truncated", "missing_list", "missing_dict", "missing_usage",
    "missing_loop", "negative", "boolean", "duplicate_intent", "short_reservation",
    "duplicate_worker", "missing_notes",
])
def test_hashed_but_inconsistent_generations_are_refused(twin, fault):
    with closing(sqlite3.connect(twin / RUN / "private" / STORE_NAME)) as db, db:
        if fault == "duplicate_worker":
            db.execute(
                "INSERT INTO checkpoint_items SELECT participant,collection,1,generation,"
                "body,body_sha256 FROM checkpoint_items WHERE collection='worker_artifacts'"
            )
        if fault == "missing_dict":
            db.execute("DELETE FROM checkpoint_items WHERE collection='worker_artifacts'")
        if fault in ("duplicate_worker", "missing_dict"):
            items = run_checkpoint.items_digest(db.execute(
                "SELECT participant,collection,ordinal,body_sha256 FROM checkpoint_items"
            ))
        if fault == "missing_notes":
            compat = json.loads(db.execute("SELECT compat_json FROM checkpoint_meta").fetchone()[0])
            compat["participants"]["run_notes"] = 1
            raw = run_checkpoint.canonical(compat)
            db.execute("UPDATE checkpoint_meta SET compat_json=?,compat_sha256=?",
                       (raw, run_checkpoint.sha256_hex(raw)))

    def change(row, body):
        if fault in ("duplicate_worker", "missing_dict") and row["generation"] >= 3:
            row["items_sha256"] = items
        if fault in {"backwards", "truncated"}:
            row["traffic_seq"] = 0 if fault == "backwards" and row["generation"] == 4 else 42
        if row["generation"] == 4:
            if fault == "duplicate_intent":
                body["intents"] *= 2
            if fault == "short_reservation":
                body["intents"][0]["reserved"] = [1]
        if row["generation"] != 3:
            return
        acc = body["participants"]["accumulator"]
        loop = body["participants"]["loop"]["scalars"]
        if fault == "duplicate_worker":
            acc["counts"]["worker_artifacts"] = 2
        if fault == "missing_list":
            del acc["counts"]["incomplete_work"]
        if fault == "missing_dict":
            del acc["counts"]["worker_artifacts"]
        if fault == "missing_usage":
            del acc["scalars"]["token_usage"]
        if fault == "missing_loop":
            del loop["rounds_started"]
        if fault == "negative":
            acc["scalars"]["steps_used"] = -1
        if fault == "boolean":
            loop["sweep_open"] = 1

    _rewrite_generations(twin, change)
    if fault == "truncated":
        with closing(sqlite3.connect(twin / RUN / "run.sqlite3")) as db, db:
            db.execute("CREATE TABLE traffic_entries(seq INTEGER, run_id TEXT)")
            db.execute("INSERT INTO traffic_entries VALUES(17,?)", (RUN,))
    _inspect_crash(twin, "archive_behind_checkpoint" if fault == "truncated"
                   else "checkpoint_corrupt")


@pytest.mark.parametrize("fault", ["json", "nested", "swapped", "twice", "early", "unstarted"])
def test_event_content_and_dispatch_binding(twin, fault):
    run_dir = twin / RUN
    events = _events(run_dir)
    if fault in ("early", "unstarted"):
        def change(row, body):
            if row["generation"] == 4:
                body["intents"].append({"id": "other", "reserved": [1, 2, 3]})
        _rewrite_generations(twin, change)
    if fault == "unstarted":
        check = _inspect_crash(twin)
        assert check["interrupted_intents"] == 2 and check["impact"] == "possible"
        return
    with closing(sqlite3.connect(run_dir / "run.sqlite3")) as db, db:
        seq, _, body = events[-1]
        completion = next(b["data"] for _, name, b in events if name == "intent_completed")
        if fault == "twice":
            for i in (1, 2):
                body.update(seq=seq + i, event="intent_completed", data=completion)
                db.execute("INSERT INTO public_events VALUES(?,?,?,?)",
                           (seq + i, "w2", body["event"], json.dumps(body)))
        else:
            if fault == "nested":
                body["data"]["worker_event"] = []
            if fault == "swapped":
                seq, _, body = events[1]
                body["data"] = {"changed": 1}
            if fault == "early":
                seq, _, body = events[15]
                body.update(event="intent_completed", intent_id="other", data=completion)
                db.execute("UPDATE public_events SET event='intent_completed' WHERE seq=?", (seq,))
            db.execute("UPDATE public_events SET body=? WHERE seq=?",
                       ("{" if fault == "json" else json.dumps(body), seq))
    if fault == "early":
        # Rebind the prefix so only ordering within the dispatch can reject it.
        events = _events(run_dir)

        def rebind(row, body):
            if row["generation"] == 4:
                prefix = [item for item in events if item[0] <= row["event_seq"]]
                row["events_sha256"] = run_checkpoint.events_digest((s, e) for s, e, _ in prefix)
                body["event_bodies_sha256"] = hashlib.sha256(
                    b"".join(run_checkpoint.canonical(item) for item in prefix)
                ).hexdigest()

        _rewrite_generations(twin, rebind)
    _inspect_crash(twin, {"swapped": "archive_behind_checkpoint", "twice": "tail_unaccounted",
                         "early": "tail_unaccounted"}.get(fault, "checkpoint_corrupt"))


@pytest.mark.parametrize("fault", ["dirty", "missing", "other_owner", "legacy"])
def test_observer_proof_survives_before_scrub_and_old_stores_still_resume(twin, fault):
    path = twin / RUN / "private" / run_checkpoint.PROOF_NAME
    record = run_checkpoint.PROOF_RECORD
    owner, epoch, checked = record.unpack(path.read_bytes())
    if fault == "dirty":
        path.write_bytes(record.pack(owner, epoch + 1, checked))
    if fault == "other_owner":
        path.write_bytes(record.pack(b"x" * 32, epoch, checked))
    if fault in ("missing", "legacy"):
        path.unlink()
    if fault == "legacy":
        def legacy(row, body):
            del body["proof_epoch"]
            del body["event_bodies_sha256"]
        _rewrite_generations(twin, legacy)
    _inspect_crash(twin, None if fault == "legacy" else "checkpoint_closed")


@pytest.mark.parametrize("phase", ["observer", "empty", "before_event", "after_event", "unlink"])
def test_late_secret_process_exit_is_durably_refused(tmp_path, phase):
    # A unique marker kept only in the private mirror. The child dies without shutdown.
    script = """
import os, sys, time
from pathlib import Path
from tests import enh06_scenario as scenario
from base_harness import private_files
from base_harness.run_checkpoint import CheckpointWriter

phase = sys.argv[2]
calls = 0
marker = 'synthetic-late-private-marker'
original = CheckpointWriter._encode_export
def encode(self, participants):
    participants["accumulator"].collections["skipped_intent_ids"].append(marker)
    return original(self, participants)
CheckpointWriter._encode_export = encode

def stop(*args):
    os._exit(73)

def probe(*args):
    global calls
    calls += 1
    if calls == 2:
        writer = manager._runs[scenario.RUN_ID].checkpoint
        if phase == 'observer':
            writer.finish_close = lambda: None
        if phase == 'empty':
            private_files._FAULTS['checkpoint_empty_commit'] = stop
        if phase == 'before_event':
            writer._witness = stop
        if phase == 'after_event':
            def witness(reason):
                CheckpointWriter._witness(writer, reason)
                stop()
            writer._witness = witness
        if phase == 'unlink':
            private_files._FAULTS['checkpoint_unlink'] = stop
        harness._store.register_run_secrets(scenario.RUN_ID, marker)
        if phase == 'observer':
            stop()
        time.sleep(10)
    return 'ok'

harness = scenario.build_harness(Path(sys.argv[1]), probe=probe)
manager = harness.create_manager()
manager.start_run(scenario.spec(), run_id=scenario.RUN_ID, recovery_binding=scenario.BINDING)
"""
    child = subprocess.run([sys.executable, "-c", script, str(tmp_path), phase], timeout=25)
    assert child.returncode == 73
    code = "checkpoint_empty" if phase == "before_event" else "checkpoint_closed"
    _inspect_crash(tmp_path, code)
    assert "synthetic-late-private-marker" not in json.dumps(_events(tmp_path / RUN))
    log = tmp_path / RUN / "private" / "checkpoint.log"
    assert not log.exists() or "synthetic-late-private-marker" not in log.read_text()
