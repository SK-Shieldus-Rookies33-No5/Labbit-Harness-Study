"""UI configuration identifiers, errors and atomic file publication."""

from __future__ import annotations

import errno
import fcntl
import os
import re
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, suppress
from http import HTTPStatus
from pathlib import Path

from base_harness.errors import HarnessError

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class UiJobApiError(HarnessError):
    """Structured HTTP API error for UI job operations."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _validate_id(value: str, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or ".." in value or pattern.fullmatch(value) is None:
        raise UiJobApiError(HTTPStatus.BAD_REQUEST, "invalid_identifier", f"invalid {label}")
    return value


@contextmanager
def config_storage_errors() -> Iterator[None]:
    try:
        yield
    except OSError as exc:
        raise UiJobApiError(
            500, "config_storage_error", "configuration storage unavailable"
        ) from exc


@contextmanager
def config_lock(root: Path, identifier: str, kind: str, *, wait_s: float = 5.0) -> Iterator[None]:
    """One bounded process-wide lock per definition, held through atomic replacement."""
    lock_dir = root / ".locks"
    lock_dir.mkdir(mode=0o700, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(lock_dir / f"{identifier}.lock", flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UiJobApiError(403, "unsafe_path", "lock file is not usable") from exc
        raise
    try:
        deadline = time.monotonic() + wait_s
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise UiJobApiError(
                        409, f"{kind}_busy", f"{kind} definition is being edited"
                    ) from None
                time.sleep(0.005)
        yield
    finally:
        os.close(fd)


def staged_json(
    target: Path,
    content: bytes | Callable[[], bytes],
    *,
    fsync: bool = False,
    prefix: str = ".tmp-",
    suffix: str = ".json",
) -> AbstractContextManager[Path]:
    """Allocate immediately so callers can handle creation errors separately from validation."""
    fd, name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=target.parent)
    path = Path(name)

    @contextmanager
    def stage() -> Iterator[Path]:
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content() if callable(content) else content)
                stream.flush()
                if fsync:
                    os.fsync(stream.fileno())
            yield path
            os.chmod(path, 0o600)
            os.replace(path, target)
        except BaseException:
            with suppress(OSError):
                path.unlink(missing_ok=True)
            raise

    return stage()
