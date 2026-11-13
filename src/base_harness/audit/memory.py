"""파일 없이 동일한 이벤트 레코드를 메모리에 보관한다."""

from collections.abc import Callable
from datetime import datetime
from threading import Lock
from typing import Any

from base_harness.types import EventType

from .events import timestamp, to_jsonable, utc_now, warn


class MemoryEventLog:
    """테스트와 조립에 사용할 이벤트 저장소."""

    def __init__(self, run_id: str = "", *, clock: Callable[[], datetime] = utc_now) -> None:
        self.records: list[dict[str, Any]] = []
        self._run_id = run_id
        self._clock = clock
        self._seq = 0
        self._lock = Lock()

    def emit(self, event: EventType, **data: Any) -> None:
        with self._lock:
            try:
                self._seq += 1
                self.records.append(
                    {
                        "seq": self._seq,
                        "ts": timestamp(self._clock()),
                        "run_id": self._run_id,
                        "event": event.value,
                        "data": to_jsonable(data),
                    }
                )
            except Exception:
                warn()

    def of_type(self, event: EventType) -> list[dict[str, Any]]:
        with self._lock:
            return [record for record in self.records if record["event"] == event.value]
