"""실패가 호출자에게 전파되지 않는 JSONL 이벤트 저장소."""

import fcntl
import json
import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock
from types import TracebackType
from typing import Any, BinaryIO

from base_harness.redaction import projected_arguments, sanitize_output
from base_harness.types import EventType

from .events import timestamp, to_jsonable, utc_now, warn
from .reader import _decode_record


def _repair_tail(path: Path, stream: BinaryIO) -> None:
    """Inspect only the final physical row while holding the writer lock."""
    offset = stream.seek(0, os.SEEK_END)
    while offset:
        size = min(offset, 8192)
        offset -= size
        stream.seek(offset)
        boundary = stream.read(size).rfind(b"\n")
        if boundary >= 0:
            offset += boundary + 1
            break
    stream.seek(offset)
    tail = stream.read()
    if not tail:
        return
    if not tail.strip(b" \t\r") or _decode_record(tail) is not None:
        stream.write(b"\n")
        stream.flush()
        return

    # Preserve both the raw fragment and its byte offset before truncation.
    with NamedTemporaryFile(
        dir=path.parent, prefix=f"{path.name}.tail-{offset}-", delete=False,
    ) as fragment:
        fragment.write(tail)
        fragment.flush()
        os.fsync(fragment.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    stream.truncate(offset)


def _open_writer(path: Path) -> BinaryIO:
    stream = path.open("a+b")
    try:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _repair_tail(path, stream)
        return stream
    except BaseException:
        stream.close()
        raise


class JsonlEventLog:
    """순번과 UTC 시각을 붙여 이벤트를 즉시 파일에 기록한다."""

    def __init__(self, path: Path, run_id: str, *, clock: Callable[[], datetime] = utc_now) -> None:
        self._path = path
        self._run_id = run_id
        self._clock = clock
        self._seq = 0
        self._lock = Lock()
        self._file: BinaryIO | None = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = _open_writer(path)
        except Exception:
            warn()

    @property
    def path(self) -> Path:
        return self._path

    def emit(self, event: EventType, **data: Any) -> None:
        with self._lock:
            try:
                if self._file is None or self._file.closed:
                    warn()
                    return
                self._seq += 1
                if isinstance(data.get("arguments"), dict):
                    data["arguments"] = projected_arguments(data["arguments"], self._run_id)
                record = {
                    "seq": self._seq,
                    "ts": timestamp(self._clock()),
                    "run_id": self._run_id,
                    "event": event.value,
                    "data": to_jsonable(data),
                }
                line = (json.dumps(sanitize_output(record), ensure_ascii=False) + "\n").encode()
                try:
                    if self._file.write(line) != len(line):
                        raise OSError("short audit write")
                    self._file.flush()
                except Exception:
                    # Only a fresh open can establish the next record boundary.
                    failed, self._file = self._file, None
                    failed.close()
                    raise
            except Exception:
                warn()

    def close(self) -> None:
        with self._lock:
            try:
                if self._file is not None:
                    self._file.close()
            except Exception:
                warn()

    def __enter__(self) -> "JsonlEventLog":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
