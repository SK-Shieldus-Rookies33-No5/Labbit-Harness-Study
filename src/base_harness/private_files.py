"""Path trust and file identity for host-private files under a run directory (ENH-06, 3.2).

A private file is trusted only under an owner-controlled root whose ancestors cannot be changed by
another user, reached by directory descriptor (never by a pathname that a rename could redirect),
and checked for type, owner, mode and link count. SQLite opens a pinned file through
`/proc/self/fd/<private_fd>/<name>`, and the file identity is compared before and after the open.

Every rule that fails raises `PathUntrusted`; callers turn that into "no store" at start and into
the refusal `path_untrusted` at recovery. No function here follows a symlink.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

PRIVATE_DIR = "private"
_DIR_FLAGS = (
    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_READ_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

# Test seams. `_STAT` replaces `os.stat` for owner injection (AT-20); `_FAULTS` maps a fault
# point name to a callable run at that point (the name swap between two identity reads).
_STAT: Callable[..., os.stat_result] = os.stat
_FAULTS: dict[str, Callable[[], None]] = {}


class PathUntrusted(Exception):
    """A path or file rule of ENH-06 section 3.2 failed; `reason` names the rule, no value."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class PlatformUnsupported(PathUntrusted):
    """`O_NOFOLLOW`, `flock` or `/proc/self/fd` is missing; the run gets no store."""


def _fault(name: str) -> None:
    hook = _FAULTS.get(name)
    if hook is not None:
        hook()


def platform_supported() -> bool:
    try:
        import fcntl  # noqa: F401
    except ImportError:  # pragma: no cover - non-POSIX
        return False
    return hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and _proc_fd_works()


def _proc_fd_works() -> bool:
    # A directory descriptor must be reachable as /proc/self/fd/<fd> (rule 4).
    try:
        fd = os.open("/", _DIR_FLAGS)
    except OSError:
        return False
    try:
        return os.path.isdir(f"/proc/self/fd/{fd}")
    finally:
        os.close(fd)


def _check_stat(info: os.stat_result, *, kind: str) -> None:
    owner = info.st_uid
    if owner not in (0, os.geteuid()):
        raise PathUntrusted(f"{kind}_owner")


def check_trusted_root(root: Path) -> Path:
    """Rule 1: the root and every ancestor up to `/` belong to root or the effective UID.

    An ancestor writable by group or others is accepted only with the sticky bit. Returns the
    resolved root (symlinks among the ancestors are resolved once, here, and then checked).
    """
    resolved = Path(os.path.realpath(root))
    for directory in (resolved, *resolved.parents):
        try:
            info = _STAT(directory, follow_symlinks=False)
        except OSError as exc:
            raise PathUntrusted("ancestor_unreadable") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise PathUntrusted("ancestor_type")
        _check_stat(info, kind="ancestor")
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise PathUntrusted("ancestor_writable")
    return resolved


class PinnedRunDir:
    """Descriptors of a run directory and its `private/` directory, opened without following.

    `run_fd` is the run directory; `private_fd` (or -1 when absent and not created) is
    `private/`, mode `0700` exactly. Both stay open until `close`, so a later rename of an
    ancestor cannot redirect a file the holder opens through them.
    """

    def __init__(self, root: Path, run_name: str, *, create_private: bool = False,
                 require_private: bool = True) -> None:
        if not platform_supported():
            raise PlatformUnsupported("platform_unsupported")
        if not run_name or "/" in run_name or run_name in {".", ".."}:
            raise PathUntrusted("run_name")
        self.root = check_trusted_root(root)
        self.run_name = run_name
        self.run_fd = -1
        self.private_fd = -1
        root_fd = os.open(self.root, _DIR_FLAGS)
        try:
            try:
                self.run_fd = os.open(run_name, _DIR_FLAGS, dir_fd=root_fd)
            except OSError as exc:
                raise PathUntrusted("run_dir") from exc
        finally:
            os.close(root_fd)
        try:
            info = os.fstat(self.run_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise PathUntrusted("run_dir_owner")
            if info.st_mode & 0o022:
                raise PathUntrusted("run_dir_writable")
            if create_private:
                with suppress(FileExistsError):
                    os.mkdir(PRIVATE_DIR, 0o700, dir_fd=self.run_fd)
            try:
                self.private_fd = os.open(PRIVATE_DIR, _DIR_FLAGS, dir_fd=self.run_fd)
            except FileNotFoundError:
                if require_private:
                    raise PathUntrusted("private_missing") from None
                self.private_fd = -1
            except OSError as exc:
                raise PathUntrusted("private_dir") from exc
            if self.private_fd >= 0:
                info = os.fstat(self.private_fd)
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                    raise PathUntrusted("private_owner")
                if stat.S_IMODE(info.st_mode) != 0o700:
                    raise PathUntrusted("private_mode")
        except BaseException:
            self.close()
            raise

    @property
    def run_dir(self) -> Path:
        return self.root / self.run_name

    def close(self) -> None:
        for name in ("private_fd", "run_fd"):
            fd = getattr(self, name)
            if fd >= 0:
                with suppress(OSError):
                    os.close(fd)
                setattr(self, name, -1)

    def __enter__(self) -> PinnedRunDir:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ files in a directory
    def _dir(self, where: str) -> int:
        fd = self.private_fd if where == "private" else self.run_fd
        if fd < 0:
            raise PathUntrusted(f"{where}_missing")
        return fd

    def check_file(self, name: str, *, where: str = "private") -> os.stat_result | None:
        """Rule 3: regular, owned by the effective UID, one link, mode `0600`; None if absent."""
        try:
            info = _STAT(name, dir_fd=self._dir(where), follow_symlinks=False)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise PathUntrusted("file_unreadable") from exc
        if not stat.S_ISREG(info.st_mode):
            raise PathUntrusted("file_type")
        if info.st_uid != os.geteuid():
            raise PathUntrusted("file_owner")
        if info.st_nlink != 1:
            raise PathUntrusted("file_links")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise PathUntrusted("file_mode")
        return info

    def identity(self, name: str, *, where: str = "private") -> tuple[int, int] | None:
        try:
            info = os.stat(name, dir_fd=self._dir(where), follow_symlinks=False)
        except FileNotFoundError:
            return None
        return (info.st_dev, info.st_ino)

    def create_file(self, name: str) -> tuple[int, int]:
        """Create `name` exclusively, mode `0600`; closed again before SQLite opens it."""
        flags = (
            os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(name, flags, 0o600, dir_fd=self._dir("private"))
        try:
            os.fchmod(fd, 0o600)
            info = os.fstat(fd)
        finally:
            os.close(fd)
        return (info.st_dev, info.st_ino)

    def sqlite_path(self, name: str) -> str:
        """Rule 4: the name under the pinned `private/` inode, as SQLite is to open it."""
        return f"/proc/self/fd/{self._dir('private')}/{name}"

    def read_bytes(self, name: str, *, where: str = "private") -> bytes | None:
        try:
            fd = os.open(name, _READ_FLAGS, dir_fd=self._dir(where))
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise PathUntrusted("file_type")
            return handle.read()

    def unlink(self, name: str, *, where: str = "private") -> bool:
        """Unlink by name relative to the pinned directory; False when it was already gone."""
        try:
            os.unlink(name, dir_fd=self._dir(where))
        except FileNotFoundError:
            return False
        return True

    def fsync(self, *, where: str = "private") -> None:
        os.fsync(self._dir(where))

    def append_line(self, name: str, line: str) -> None:
        """Append one line to a private `0600` log, created on first use."""
        flags = (
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(name, flags, 0o600, dir_fd=self._dir("private"))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise PathUntrusted("log_file")
            os.write(fd, (line.rstrip("\n") + "\n").encode("utf-8"))
        finally:
            os.close(fd)


def file_signature(dir_fd: int, name: str) -> tuple[int, int, int, int] | None:
    """(dev, ino, size, mtime_ns) of a name relative to a directory descriptor; None if absent."""
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def copy_from(dir_fd: int, name: str, target: Path) -> bool:
    """Copy `name` (relative to `dir_fd`, never followed) into `target`; False if absent."""
    try:
        fd = os.open(name, _READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, "rb") as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise PathUntrusted("file_type")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        out = os.open(target, flags, 0o600)
        with os.fdopen(out, "wb") as dst:
            while chunk := src.read(1 << 20):
                dst.write(chunk)
    return True


__all__ = [
    "PRIVATE_DIR",
    "PathUntrusted",
    "PinnedRunDir",
    "PlatformUnsupported",
    "check_trusted_root",
    "copy_from",
    "file_signature",
    "platform_supported",
]
