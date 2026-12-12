"""Read-only writer liveness for CLI runs and UI runs after service restart.

Contract owner: `UiJobService._read_run_snapshot` (`src/base_harness/ui_jobs.py`), with the
liveness lock held by `RunManager` via `run_lock.acquire_new`. A CLI `run-plan`
killed before it wrote `archive.ended_at` leaves an archive that reads as running forever. What
a user would observe if this broke:

* a SIGKILLed or crashed CLI run stuck on "실행 중" in the run list and detail page;
* a CLI run that is still alive shown as "중단됨" (wrong in the dangerous direction: the operator
  would think a scan stopped while it still sends traffic);
* a planted symlink or odd `.run.lock` turning a run's status into a claim nobody checked;
* a settled run re-labelled as interrupted because its writer has exited.

Expected values come from the archive's own state (`RunDB.initialize` leaves it open with no
`ended_at`, like a writer killed mid-run) and from a real child process holding the lock.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest

from base_harness import run_lock, run_plan
from base_harness.engine import RunManager
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB
from base_harness.ui_jobs import UiJobService
from tests.test_ui_cli_runs import _cli_source, _service, cli_run  # noqa: F401 (fixtures)

_RUN = "open-run"
_LOCK = ".run.lock"
_INTERRUPTED = {
    "status": "interrupted",
    "is_terminal": True,
    "stop_reason": "process_terminated",
    "objective_outcome": "interrupted",
}
_RUNNING = {
    "status": "running",
    "is_terminal": False,
    "stop_reason": None,
    "objective_outcome": None,
}


@pytest.fixture
def open_run(tmp_path) -> dict[str, Any]:
    """A CLI archive that was started and never settled (no ended_at, no published report)."""
    root = tmp_path / "runs"
    run_dir = root / _RUN
    run_dir.mkdir(parents=True)
    RunDB(run_dir / RUN_DB_NAME).initialize(_RUN)
    service = _service(tmp_path, cli_runs_dir=root)
    yield {"root": root, "run_dir": run_dir, "service": service}
    service.close()


def _verdict(service: UiJobService, *, source: str | None = "cli") -> dict[str, Any]:
    (listed,) = service.list_runs("local")["runs"]
    detail = service.get_run("local", _RUN)
    keys = ("status", "is_terminal", "stop_reason", "objective_outcome", "liveness")
    picked = {key: listed.get(key) for key in keys}
    # The list and the run endpoint classify through the same snapshot.
    assert {key: detail.get(key) for key in keys} == picked
    assert listed.get("recovery") == detail.get("recovery") == {"state": "unknown"}
    assert listed.get("source") == source and listed["ended_at"] in (None, "")
    return picked


def _age(run_dir: Path, seconds: float) -> None:
    then = time.time() - seconds
    for path in run_dir.iterdir():
        if path.name.startswith(RUN_DB_NAME):
            os.utime(path, (then, then), follow_symlinks=False)


def _archive_state(run_dir: Path) -> dict[str, tuple[int, int, bytes]]:
    return {
        p.name: (p.lstat().st_mtime_ns, p.lstat().st_size, p.read_bytes())
        for p in sorted(run_dir.iterdir()) if p.name.startswith(RUN_DB_NAME)
    }


_HOLDER = """
import sys
from pathlib import Path
from base_harness import run_lock
held = run_lock.acquire_new(Path(sys.argv[1]))
print("locked" if held is not None else "unlocked", flush=True)
sys.stdin.read()
"""


@pytest.mark.parametrize("lock_state", ["terminated", "live", "unknown"])
def test_ui_run_liveness_after_service_restart(tmp_path, lock_state) -> None:
    out_dir = tmp_path / "ui-out"
    run_dir = out_dir / _RUN
    service = _service(tmp_path, cli_runs_dir=None)
    try:
        service._store.reserve_start("local", "request-ui", "fixture-job", _RUN)
        run_dir.mkdir()
        RunDB(run_dir / RUN_DB_NAME).initialize(_RUN)
        service._store.mark_started("local", "request-ui", "fixture-job", _RUN, run_dir, "fixture")
    finally:
        service.close()

    private = run_dir / "private"
    private.mkdir()
    (private / "run_checkpoint.sqlite3-journal").write_bytes(b"unread private fixture")
    _age(run_dir, 3 * 3600)
    if lock_state != "unknown":
        holder = subprocess.Popen(
            [sys.executable, "-c", _HOLDER, str(run_dir)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
    else:
        holder = None

    def tree() -> dict[str, str | None]:
        return {
            str(path.relative_to(run_dir)): sha256(path.read_bytes()).hexdigest()
            if path.is_file() else None
            for path in run_dir.rglob("*")
        }

    try:
        if holder is not None:
            assert holder.stdout.readline().strip() == "locked"
            if lock_state == "terminated":
                holder.kill()
                holder.wait(timeout=10)
        before = tree()
        restarted = _service(tmp_path, cli_runs_dir=None)
        try:
            expected = _INTERRUPTED if lock_state == "terminated" else _RUNNING
            assert _verdict(restarted, source=None) == {**expected, "liveness": lock_state}
            assert tree() == before
        finally:
            restarted.close()
    finally:
        if holder is not None:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=10)
            holder.stdout.close()
            holder.stdin.close()


def test_live_writer_keeps_running_and_sigkill_turns_it_interrupted(open_run) -> None:
    run_dir, service = open_run["run_dir"], open_run["service"]
    # The archive is old enough that only the lock can keep it "running".
    _age(run_dir, 3 * 3600)
    holder = subprocess.Popen(
        [sys.executable, "-c", _HOLDER, str(run_dir)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "locked"
        assert _verdict(service) == {**_RUNNING, "liveness": "live"}
        # Repeated probes never steal or break the writer's lock.
        assert _verdict(service) == {**_RUNNING, "liveness": "live"}
        holder.kill()  # SIGKILL: no finally, no atexit; only the kernel releases the lock
        holder.wait(timeout=10)
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=10)
        holder.stdout.close()
        holder.stdin.close()
    assert (run_dir / _LOCK).is_file()
    assert _verdict(service) == {**_INTERRUPTED, "liveness": "terminated"}


def test_lock_held_in_process_then_released(open_run) -> None:
    run_dir, service = open_run["run_dir"], open_run["service"]
    held = run_lock.acquire_new(run_dir)
    assert held is not None
    try:
        assert _verdict(service) == {**_RUNNING, "liveness": "live"}
    finally:
        held.release()
    # The lock file decides even for a freshly written archive: a released lock is a dead writer.
    assert _verdict(service) == {**_INTERRUPTED, "liveness": "terminated"}


def test_legacy_run_without_lock_and_stale_archive_is_interrupted(open_run) -> None:
    run_dir, service = open_run["run_dir"], open_run["service"]
    _age(run_dir, 1800 + 120)
    before = _archive_state(run_dir)
    assert _verdict(service) == {**_INTERRUPTED, "liveness": "unknown"}
    # Reading must not touch the archive, or the next read would see it as fresh again.
    assert _verdict(service) == {**_INTERRUPTED, "liveness": "unknown"}
    assert _archive_state(run_dir) == before
    assert not (run_dir / _LOCK).exists()


def test_legacy_run_without_lock_and_fresh_archive_keeps_running(open_run) -> None:
    run_dir, service = open_run["run_dir"], open_run["service"]
    _age(run_dir, 1800 - 120)
    assert _verdict(service) == {**_RUNNING, "liveness": "unknown"}


def test_any_recent_archive_file_keeps_a_legacy_run_running(open_run) -> None:
    run_dir, service = open_run["run_dir"], open_run["service"]
    _age(run_dir, 3 * 3600)
    wal = run_dir / f"{RUN_DB_NAME}-wal"
    created = not wal.exists()
    if created:
        wal.write_bytes(b"")
    try:
        assert _verdict(service) == {**_RUNNING, "liveness": "unknown"}
        _age(run_dir, 3 * 3600)
        assert _verdict(service) == {**_INTERRUPTED, "liveness": "unknown"}
    finally:
        if created:
            wal.unlink()


@pytest.mark.parametrize("kind", ["symlink_to_unlocked_file", "dangling_symlink", "directory"])
def test_unusual_lock_path_never_declares_a_run_dead(open_run, tmp_path, kind) -> None:
    run_dir, service = open_run["run_dir"], open_run["service"]
    # Even an old archive stays running when the existing lock path cannot be trusted.
    _age(run_dir, 3 * 3600)
    lock = run_dir / _LOCK
    outside = tmp_path / "outside.lock"
    if kind == "symlink_to_unlocked_file":
        outside.write_bytes(b"")
        lock.symlink_to(outside)
    elif kind == "dangling_symlink":
        lock.symlink_to(tmp_path / "missing.lock")
    else:
        lock.mkdir()
    assert _verdict(service) == {**_RUNNING, "liveness": "unknown"}
    # Paired case: the same stale run with a plain, unlocked lock file is interrupted.
    if lock.is_symlink():
        lock.unlink()
    else:
        lock.rmdir()
    lock.touch(mode=0o600)
    assert _verdict(service) == {**_INTERRUPTED, "liveness": "terminated"}
    if kind == "symlink_to_unlocked_file":
        assert outside.read_bytes() == b""


def test_probe_error_keeps_prior_status(open_run, monkeypatch) -> None:
    run_dir, service = open_run["run_dir"], open_run["service"]
    (run_dir / _LOCK).touch(mode=0o600)
    _age(run_dir, 3 * 3600)

    def fail_probe(path: Path) -> run_lock.Liveness:
        assert path == run_dir
        raise OSError("probe failed")

    monkeypatch.setattr(run_lock, "probe", fail_probe)
    assert _verdict(service) == {**_RUNNING, "liveness": "unknown"}


def test_writer_never_unlinks_or_replaces_the_lock_file(tmp_path, monkeypatch) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    lock = run_dir / _LOCK
    before = run_lock.acquisitions
    link = os.link
    published_inode = None

    def publish(temp, path):
        nonlocal published_inode
        published_inode = temp.stat().st_ino
        with temp.open("rb") as reader, pytest.raises(BlockingIOError):
            run_lock.fcntl.flock(reader, run_lock.fcntl.LOCK_SH | run_lock.fcntl.LOCK_NB)
        link(temp, path)

    monkeypatch.setattr(run_lock.os, "link", publish)
    held = run_lock.acquire_new(run_dir)
    assert held is not None
    try:
        assert run_lock.acquisitions == before + 1
        assert lock.stat().st_mode & 0o777 == 0o600
        inode = lock.stat().st_ino
        assert inode == published_inode
        assert sorted(p.name for p in run_dir.iterdir()) == [_LOCK]
    finally:
        held.release()
    assert lock.is_file() and lock.stat().st_ino == inode and lock.stat().st_size == 0
    # A second writer in the same folder neither swaps nor removes the existing lock file.
    assert run_lock.acquire_new(run_dir) is None
    assert run_lock.acquisitions == before + 1
    assert lock.stat().st_ino == inode
    assert sorted(p.name for p in run_dir.iterdir()) == [_LOCK]


def test_writer_without_working_flock_publishes_no_lock(tmp_path, monkeypatch) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    def no_locks(fd, op):
        raise OSError(37, "No locks available")

    monkeypatch.setattr(run_lock.fcntl, "flock", no_locks)
    assert run_lock.acquire_new(run_dir) is None
    # No unlocked .run.lock that would read as "process gone"; no temp file either.
    assert list(run_dir.iterdir()) == []


def test_writer_refuses_a_planted_lock_symlink(tmp_path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    target = tmp_path / "victim"
    target.write_bytes(b"keep")
    (run_dir / _LOCK).symlink_to(target)
    assert run_lock.acquire_new(run_dir) is None
    assert target.read_bytes() == b"keep" and (run_dir / _LOCK).is_symlink()


def test_real_cli_run_holds_the_lock_while_running_and_stays_settled_after(
    tmp_path, monkeypatch
) -> None:
    from tests.test_ui_existing_jobs import _ScriptedModel, _write_cli_job

    observed: dict[str, Any] = {}
    execute = RunManager._execute_run

    def observe_lock(manager, entry, after_run):
        observed["liveness_during_run"] = run_lock.probe(entry.run_dir)
        return execute(manager, entry, after_run)

    monkeypatch.setattr(RunManager, "_execute_run", observe_lock)
    job = _write_cli_job(tmp_path / "experiments", name="lock-exp")
    result = run_plan.run_experiment(
        run_plan.load_experiment(job), model=_ScriptedModel(), out_dir=tmp_path / "runs"
    )
    run_dir = Path(result.run_dir)
    assert observed == {"liveness_during_run": "live"}
    lock = run_dir / _LOCK
    assert lock.is_file() and not lock.is_symlink()
    assert lock.stat().st_mode & 0o777 == 0o600
    assert run_lock.probe(run_dir) == "terminated"  # released when the run returned
    service = _service(tmp_path, cli_runs_dir=tmp_path / "runs")
    try:
        (listed,) = service.list_runs("local")["runs"]
        # A settled run is never re-labelled although its writer is gone.
        assert listed["status"] == result.status and listed["is_terminal"] is True
        assert listed["stop_reason"] != "process_terminated"
    finally:
        service.close()


def test_run_finishing_between_read_and_probe_shows_its_real_verdict(
    open_run, monkeypatch
) -> None:
    """The writer settles the archive, then drops its lock, between the UI's read and probe."""
    run_dir, service = open_run["run_dir"], open_run["service"]
    (run_dir / _LOCK).touch(mode=0o600)  # released by the time the probe looks
    probes: list[Path] = []
    real_probe = run_lock.probe

    def writer_finishes_then_probe(path: Path) -> run_lock.Liveness:
        probes.append(path)
        if len(probes) == 1:
            # What the engine commits when a run ends: engine_run_finished sets ended_at.
            RunDB(path / RUN_DB_NAME).append_events([{
                "seq": 1, "ts": "2026-12-09T00:00:01Z", "run_id": _RUN,
                "event": "engine_run_finished", "round_index": 0,
                "intent_id": "", "worker_run_id": "",
                "data": {"status": "completed", "stop_reason": "planner_completed"},
            }])
        return real_probe(path)

    monkeypatch.setattr(run_lock, "probe", writer_finishes_then_probe)
    raced = service.list_runs("local")["runs"][0]
    assert probes == [run_dir]
    # Expected: what a reader that did not race sees in the same settled archive.
    settled = service.get_run("local", _RUN)
    assert len(probes) == 1  # an ended archive is never probed
    keys = ("status", "is_terminal", "stop_reason", "objective_outcome", "settlement_missing")
    assert {k: raced[k] for k in keys} == {k: settled[k] for k in keys} == {
        "status": "completed",
        "is_terminal": True,
        "stop_reason": "planner_completed",
        "objective_outcome": "incomplete",
        "settlement_missing": True,
    }
    assert raced["ended_at"]


def test_settled_archive_without_lock_is_not_reclassified(cli_run) -> None:  # noqa: F811
    run_dir = cli_run["run_dir"]
    (run_dir / _LOCK).unlink(missing_ok=True)
    _age(run_dir, 3 * 3600)
    service = _service(cli_run["tmp"], cli_runs_dir=cli_run["root"])
    try:
        (listed,) = service.list_runs("local")["runs"]
        assert listed["status"] == cli_run["status"] and listed["is_terminal"] is True
        assert listed["stop_reason"] != "process_terminated"
    finally:
        service.close()
