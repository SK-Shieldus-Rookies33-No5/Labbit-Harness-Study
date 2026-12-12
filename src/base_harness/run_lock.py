"""The per-run writer lock `<run_dir>/.run.lock` (ENH-06, 5.1).

One module, one owner. `RunManager` takes the lock before it creates `run.sqlite3` and releases it
after the run's last archive write; a recovery takes the existing lock as its first step after the
path check. The lock file is created once, through a private temporary name that is hard-linked
into place, and is never unlinked or replaced afterwards, so its inode identity is stable for
every holder and every prober. An `flock` belongs to an open file description: a second
acquisition in the same process through a new descriptor is refused like any other.
"""

from __future__ import annotations

import os
import stat
from contextlib import suppress
from pathlib import Path
from typing import Literal
from uuid import uuid4

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

LOCK_NAME = ".run.lock"

Liveness = Literal["live", "terminated", "unknown"]

# Counts every successful acquisition in this process (AT-21 spies on it).
acquisitions = 0


class RunLockError(Exception):
    """`code` is `run_ownership_unverifiable` or `run_active`."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class RunLock:
    """A held exclusive `flock` on a run's lock file."""

    def __init__(self, fd: int, run_dir: Path) -> None:
        self.fd = fd
        self.run_dir = run_dir

    @property
    def held(self) -> bool:
        return self.fd >= 0

    def release(self) -> None:
        """Unlock and close only; the file stays, so its identity never changes."""
        fd, self.fd = self.fd, -1
        if fd < 0 or fcntl is None:
            return
        with suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with suppress(OSError):
            os.close(fd)


def _taken() -> None:
    global acquisitions
    acquisitions += 1


def acquire_new(run_dir: Path) -> RunLock | None:
    """Create and hold the lock of a new run; None where no lock can be had.

    The lock is taken on a private temporary name and only then hard-linked to `.run.lock`, so
    the published name never exists unlocked while the writer lives. An existing name is never
    clobbered. A lock that cannot be taken never fails a run (the run then gets no store).
    """
    if fcntl is None:
        return None
    path = Path(run_dir) / LOCK_NAME
    temp = Path(run_dir) / f"{LOCK_NAME}.{os.getpid()}.{uuid4().hex[:8]}.tmp"
    flags = (
        os.O_RDWR | os.O_CREAT | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(temp, flags, 0o600)
    except OSError:
        return None
    try:
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.link(temp, path)  # EEXIST: never clobber another lock file's identity
        except OSError:
            os.close(fd)
            return None
        _taken()
        return RunLock(fd, Path(run_dir))
    finally:
        with suppress(OSError):
            temp.unlink()


def _checked_open(run_dir_fd: int, *, write: bool) -> tuple[int, os.stat_result]:
    flags = (
        (os.O_RDWR if write else os.O_RDONLY) | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        named = os.stat(LOCK_NAME, dir_fd=run_dir_fd, follow_symlinks=False)
    except FileNotFoundError as exc:
        raise RunLockError("run_ownership_unverifiable", "lock_missing") from exc
    except OSError as exc:
        raise RunLockError("run_ownership_unverifiable", "lock_unreadable") from exc
    if (
        not stat.S_ISREG(named.st_mode) or named.st_uid != os.geteuid()
        or named.st_nlink != 1 or stat.S_IMODE(named.st_mode) != 0o600
    ):
        raise RunLockError("run_ownership_unverifiable", "lock_file")
    try:
        fd = os.open(LOCK_NAME, flags, dir_fd=run_dir_fd)
    except OSError as exc:
        raise RunLockError("run_ownership_unverifiable", "lock_open") from exc
    if not os.path.samestat(named, os.fstat(fd)):
        os.close(fd)
        raise RunLockError("run_ownership_unverifiable", "lock_identity")
    return fd, named


def acquire_existing(run_dir_fd: int, run_dir: Path) -> RunLock:
    """Take the lock of an existing run through its directory descriptor; creates nothing."""
    if fcntl is None:
        raise RunLockError("run_ownership_unverifiable", "platform")
    fd, _ = _checked_open(run_dir_fd, write=True)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise RunLockError("run_active") from exc
    except OSError as exc:
        os.close(fd)
        raise RunLockError("run_ownership_unverifiable", "flock") from exc
    _taken()
    return RunLock(fd, Path(run_dir))


def probe(run_dir: Path) -> Liveness:
    """Shared, non-blocking probe: `live` when another process holds the lock, `terminated`
    when the verified lock file is free, `unknown` without a verifiable lock file."""
    if fcntl is None:
        return "unknown"
    try:
        dir_fd = os.open(
            run_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
    except OSError:
        return "unknown"
    try:
        try:
            fd, _ = _checked_open(dir_fd, write=False)
        except RunLockError:
            return "unknown"
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return "live"
            except OSError:
                return "unknown"
            fcntl.flock(fd, fcntl.LOCK_UN)
            return "terminated"
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


__all__ = [
    "LOCK_NAME", "Liveness", "RunLock", "RunLockError", "acquire_existing", "acquire_new", "probe",
]
