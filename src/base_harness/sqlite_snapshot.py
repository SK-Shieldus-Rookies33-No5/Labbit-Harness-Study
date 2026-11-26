"""Bounded private SQLite WAL snapshots shared by archive and traffic readers."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

from base_harness.errors import TrafficReadWait, TrafficSchemaError, TrafficStoreBusy

_SNAPSHOT_SECONDS = 1.0
_SNAPSHOT_ATTEMPTS = 5


def lock_private_directory(directory: int, deadline: float | None) -> None:
    """Acquire an exclusive directory lock within the caller's monotonic deadline."""
    import fcntl

    if deadline is None:
        fcntl.flock(directory, fcntl.LOCK_EX)
        return
    while True:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(remaining, 0.01))


def check_rollback_journal(path: Path) -> None:
    # The immutable SQLite reader would skip recovery. Leave it to the writer.
    journal = Path(f"{path}-journal")
    try:
        info = journal.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise TrafficSchemaError("unsafe rollback journal")
    if info.st_size:
        raise TrafficStoreBusy(
            "nonempty rollback journal present", reason=TrafficReadWait.ROLLBACK_JOURNAL_PRESENT
        )


def copy_snapshot_file(source: Path, target: Path, size: int, deadline: float) -> None:
    # Copy only the original extent even when another process appends continuously.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(source, flags), "rb") as src, target.open("wb") as dst:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise TrafficSchemaError("invalid snapshot source")
        while size:
            if time.monotonic() >= deadline:
                raise TrafficStoreBusy("snapshot copy deadline exceeded")
            chunk = src.read(min(size, 1024 * 1024))
            if not chunk:
                raise TrafficStoreBusy("snapshot source truncated")
            dst.write(chunk)
            size -= len(chunk)


def copy_wal_snapshot(
    path: Path,
    wal: Path,
    copy: Path,
    *,
    copy_file=copy_snapshot_file,
    check_journal=check_rollback_journal,
    deadline: float | None = None,
) -> str:
    """Copy a stable database/WAL pair to a caller-owned private destination."""
    def version(file: Path) -> tuple[int, int, int]:
        info = file.stat()
        return info.st_ino, info.st_size, info.st_ctime_ns

    attempt_deadline = time.monotonic() + _SNAPSHOT_SECONDS
    deadline = attempt_deadline if deadline is None else min(deadline, attempt_deadline)
    for attempt in range(_SNAPSHOT_ATTEMPTS):
        stable = False
        try:
            before = version(path), version(wal)
            copy_file(path, copy, before[0][1], deadline)
            # A changed pair already disqualifies this attempt. Skip the costly WAL copy.
            if before == (version(path), version(wal)):
                copy_file(wal, Path(f"{copy}-wal"), before[1][1], deadline)
                stable = before == (version(path), version(wal))
        except (FileNotFoundError, TrafficStoreBusy):
            pass
        check_journal(path)
        if stable and time.monotonic() < deadline:
            return copy.as_uri() + "?mode=ro"
        remaining = deadline - time.monotonic()
        if remaining <= 0 or attempt + 1 == _SNAPSHOT_ATTEMPTS:
            break
        time.sleep(min(0.01 * (2**attempt), remaining))
    raise TrafficStoreBusy("stable traffic snapshot unavailable")
