"""실패가 호출자에게 전파되지 않는 JSONL 이벤트 저장소."""

import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from threading import Lock
from types import TracebackType
from typing import Any, TextIO

from base_harness.redaction import projected_arguments, sanitize_output
from base_harness.types import EventType

from .events import timestamp, to_jsonable, utc_now, warn


class JsonlEventLog:
    """순번과 UTC 시각을 붙여 이벤트를 즉시 파일에 기록한다."""

    def __init__(self, path: Path, run_id: str, *, clock: Callable[[], datetime] = utc_now) -> None:
        self._path = path
        self._run_id = run_id
        self._clock = clock
        self._seq = 0
        self._lock = Lock()
        self._file: TextIO | None = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = path.open("a", encoding="utf-8")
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
                line = json.dumps(sanitize_output(record), ensure_ascii=False)
                self._file.write(line + "\n")
                self._file.flush()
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
