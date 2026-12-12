"""UI configuration identifiers, errors and atomic file publication."""

from __future__ import annotations

import os
import re
import tempfile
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
