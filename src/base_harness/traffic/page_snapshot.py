"""Short-lived reuse of one validated private WAL read transaction for audit pages."""

from __future__ import annotations

import ctypes
import os
import select
import sqlite3
import stat
import sys
import time
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Lock, Timer
from typing import Any, NamedTuple

from base_harness.errors import TrafficStoreBusy
from base_harness.traffic.store import TrafficSchemaError, TrafficStore

_MAX_BYTES = 64 * 1024 * 1024
_MAX_SECONDS = 2.0
_MAX_ENTRIES = 2
_JOIN_SECONDS = 0.05


class _FileVersion(NamedTuple):
    device: int
    inode: int
    size: int
    ctime_ns: int
    mtime_ns: int


def _identity(path: Path) -> tuple[_FileVersion, ...]:
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or Path(f"{path}-shm").is_symlink():
        raise ValueError("redirected run directory")
    result = []
    for file in (path, Path(f"{path}-wal")):
        info = file.lstat()
        if info.st_dev != parent.st_dev or not stat.S_ISREG(info.st_mode) or not info.st_size:
            raise ValueError("not a local regular WAL pair")
        result.append(
            _FileVersion(info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns)
        )
    return tuple(result)


def _watch(path: Path) -> int | None:
    """Linux local filesystems only. Any queued event disqualifies the copy."""
    if sys.platform != "linux":
        return None
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # inotify does not report changes made on another host's network mount.
        info = Path(f"/proc/self/fdinfo/{directory}").read_text()
        mount = next(line.split()[1] for line in info.splitlines() if line.startswith("mnt_id:"))
        with Path("/proc/self/mountinfo").open() as mounts:
            local = any(
                line.split(" ", 1)[0] == mount
                and line.split(" - ", 1)[1].split()[0] in {"tmpfs", "ext4", "xfs", "btrfs"}
                for line in mounts
            )
        if not local:
            return None
        libc = ctypes.CDLL(None)
        add_watch = libc.inotify_add_watch
        fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        if fd < 0:
            return None
        # Watch the directory for path/sidecar changes, and the actual inodes for writes
        # through other names (hard links). Queue overflow also makes the fd readable.
        changes = 0x002 | 0x004 | 0x008 | 0x040 | 0x080 | 0x100 | 0x200 | 0x400 | 0x800
        for target in (path.parent, path, Path(f"{path}-wal")):
            if add_watch(fd, os.fsencode(target), changes) < 0:
                os.close(fd)
                return None
        return fd
    finally:
        os.close(directory)


@dataclass
class _PageSnapshot:
    key: tuple[str, Path]
    identity: tuple[_FileVersion, ...]
    watch: int
    store: TrafficStore
    expires: float
    size: int
    private_path: Path
    private_identity: tuple[_FileVersion, ...]
    readers: int = 0
    timer: Timer | None = None

    def current(self) -> bool:
        try:
            if time.monotonic() >= self.expires or _identity(self.key[1]) != self.identity:
                return False
            if _identity(self.private_path) != self.private_identity:
                return False
            TrafficStore._check_rollback_journal(self.private_path)
            TrafficStore._check_rollback_journal(self.key[1])
            poll = select.poll()
            poll.register(self.watch, select.POLLIN)
            return not poll.poll(0)
        except (OSError, ValueError, TrafficStoreBusy):
            return False

    def close(self) -> None:
        try:
            self.store.close()
        finally:
            os.close(self.watch)


class TrafficPageSnapshots:
    """Bounded, per-harness reuse of private read transactions across HTTP pages."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._entries: dict[tuple[str, Path], _PageSnapshot] = {}
        self._held_bytes = 0
        self._held_count = 0
        self._pending: dict[tuple[str, Path], Event] = {}

    def _expire(self, entry: _PageSnapshot) -> None:
        with self._lock:
            if self._entries.get(entry.key) is not entry:
                return
            del self._entries[entry.key]
            if entry.timer is not None:
                entry.timer.cancel()
                entry.timer = None
            if entry.readers:
                return
        self._dispose(entry)

    def _dispose(self, entry: _PageSnapshot) -> None:
        try:
            entry.close()
        finally:
            with self._lock:
                self._held_bytes -= entry.size
                self._held_count -= 1

    def _acquire(self, key: tuple[str, Path]) -> _PageSnapshot | None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                entry.readers += 1
            return entry

    def _release(self, entry: _PageSnapshot) -> None:
        with self._lock:
            entry.readers -= 1
            if entry.readers or self._entries.get(entry.key) is entry:
                return
        self._dispose(entry)

    def read(
        self, run_id: str, path: Path, query: Callable[[TrafficStore], dict[str, Any]]
    ) -> dict[str, Any]:
        key = (run_id, path.absolute())

        # A cache consumer gets exactly one replay against a fresh snapshot if a writer
        # invalidates its copy while the query is running.
        def reuse() -> dict[str, Any] | None:
            entry = self._acquire(key)
            if entry is None:
                return None
            try:
                if entry.current():
                    try:
                        with entry.store.private_reader() as reader:
                            result = query(reader)
                    except (sqlite3.Error, TrafficSchemaError, TrafficStoreBusy, OSError):
                        pass  # If a private reader fails, use the authoritative source once.
                    else:
                        if entry.current():
                            return result
                self._expire(entry)
                return None
            finally:
                self._release(entry)

        result = reuse()
        if result is not None:
            return result
        with self._lock:
            pending = self._pending.get(key)
            leader = pending is None and len(self._pending) < _MAX_ENTRIES
            if leader:
                self._pending[key] = Event()
        try:
            if pending is not None:
                pending.wait(_JOIN_SECONDS)
            result = reuse()
            if result is not None:
                return result
            return self._fresh(key, path, query)
        finally:
            if leader:
                with self._lock:
                    self._pending.pop(key).set()

    def _fresh(
        self, key: tuple[str, Path], path: Path, query: Callable[[TrafficStore], dict[str, Any]]
    ) -> dict[str, Any]:
        with ExitStack() as resources:
            watch = None
            try:
                identity = _identity(path)
                if sum(file.size for file in identity) <= _MAX_BYTES:
                    watch = _watch(path)
            except (OSError, ValueError, AttributeError, StopIteration):
                pass  # Unsupported or uncertain monitoring uses the original read path.
            if watch is not None:
                resources.callback(os.close, watch)
            store = resources.enter_context(TrafficStore(path, read_only=True))
            result = query(store)
            if watch is None or not result["has_more"]:
                return result
            snapshot = store.private_snapshot_info()
            if snapshot is None:
                return result
            private_path, size = snapshot
            if size > _MAX_BYTES:
                return result
            try:
                private_identity = _identity(private_path)
            except (OSError, ValueError):
                return result
            entry = _PageSnapshot(
                key,
                identity,
                watch,
                store,
                time.monotonic() + _MAX_SECONDS,
                size,
                private_path,
                private_identity,
            )
            if not entry.current():
                return result
            with self._lock:
                if (
                    key not in self._entries
                    and self._held_count < _MAX_ENTRIES
                    and size + self._held_bytes <= _MAX_BYTES
                ):
                    timer = Timer(_MAX_SECONDS, self._expire, (entry,))
                    timer.daemon = True
                    try:
                        timer.start()
                    except RuntimeError:
                        return result
                    entry.timer = timer
                    self._entries[key] = entry
                    self._held_count += 1
                    self._held_bytes += size
                    resources.pop_all()
            return result
