"""HTTP 트랜잭션 저장소: 도구가 주고받은 요청·응답 원본을 실행 단위로 보관한다.

레코드는 day2 "공통 수집 레코드"(proposal-2)의 부분집합이다. `transaction_id`는 그 요청을
보낸 도구 호출의 call_id와 같아서, 판정 → 이벤트 로그 → HTTP 원본을 하나의 id로 잇는다.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Lock
from typing import Any

from base_harness.redaction import MASK, mask_record

SCHEMA_VERSION = "base-harness-tx-1"
TIMING_DEFINITION = (
    "요청 전송 시작부터 응답 본문 수신 완료(또는 수신 상한 도달)까지의 클라이언트 측 시간. "
    "서버 처리 시간이나 네트워크 RTT가 아니다."
)

Record = dict[str, Any]


class PointerError(LookupError):
    """JSON Pointer가 문서의 값을 가리키지 않는다."""


def resolve_pointer(document: Any, pointer: str) -> Any:
    """RFC 6901 JSON Pointer를 해석한다. 빈 문자열은 문서 전체다."""
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise PointerError(f"pointer must start with '/': {pointer!r}")
    current = document
    for raw in pointer[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list) and token.isdecimal() and int(token) < len(current):
            current = current[int(token)]
        else:
            raise PointerError(f"no value at {pointer!r} (stopped at {token!r})")
    return current


class TransactionStore:
    """실행(run_id)별 트랜잭션 보관소. 하네스 인스턴스 하나가 소유한다.

    워커 실행 중에는 `worker_run_id` 단위 원문 트랜잭션을 메모리에 보관하며,
    선택적 `durable_sink`(예: `TrafficStore`)가 연결되면
    `bind_worker(worker_run_id, run_id, intent_id)` 매핑을 통해 마스킹된 영구 저장소에도
    동시에 기록한다.
    """

    def __init__(
        self,
        durable_sink: Any | None = None,
        *,
        traffic_store: Any | None = None,
    ) -> None:
        if (
            durable_sink is not None
            and traffic_store is not None
            and durable_sink is not traffic_store
        ):
            raise ValueError("pass only one of durable_sink or traffic_store")
        self._durable_sink: Any | None = durable_sink if durable_sink is not None else traffic_store
        self._runs: dict[str, dict[str, Record]] = {}
        self._worker_bindings: dict[str, tuple[str, str]] = {}
        self._lock = Lock()

    @property
    def durable_sink(self) -> Any | None:
        with self._lock:
            return self._durable_sink

    @property
    def traffic_store(self) -> Any | None:
        with self._lock:
            return self._durable_sink

    def set_durable_sink(self, sink: Any | None) -> None:
        """영구 트래픽 저장소 싱크를 설정하거나 해제한다."""
        with self._lock:
            self._durable_sink = sink

    def bind_worker(self, worker_run_id: str, run_id: str, intent_id: str = "") -> None:
        """워커 실행 ID를 상위 `(run_id, intent_id)` 상관관계에 명시적으로 바인딩한다."""
        if not isinstance(worker_run_id, str) or not worker_run_id.strip():
            raise ValueError("worker_run_id must be a nonempty string")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a nonempty string")
        if not isinstance(intent_id, str):
            raise ValueError("intent_id must be a string")
        target = (run_id, intent_id)
        with self._lock:
            existing = self._worker_bindings.get(worker_run_id)
            if existing is not None and existing != target:
                raise ValueError(
                    f"worker_run_id {worker_run_id!r} is already bound to {existing!r}"
                )
            self._worker_bindings[worker_run_id] = target

    def unbind_worker(self, worker_run_id: str) -> None:
        """워커 실행 ID의 상위 상관관계 바인딩을 해제한다(멱등)."""
        with self._lock:
            self._worker_bindings.pop(worker_run_id, None)

    def unbind(self, worker_run_id: str) -> None:
        """`unbind_worker`의 별칭."""
        self.unbind_worker(worker_run_id)

    def get_worker_binding(self, worker_run_id: str) -> tuple[str, str] | None:
        """워커 실행 ID에 바인딩된 `(run_id, intent_id)`를 반환한다."""
        with self._lock:
            return self._worker_bindings.get(worker_run_id)

    @contextmanager
    def worker_binding(
        self, worker_run_id: str, run_id: str, intent_id: str = ""
    ) -> Iterator[None]:
        """블록 실행 동안 워커 상관관계를 바인딩하고 종료 시 해제한다."""
        self.bind_worker(worker_run_id, run_id, intent_id)
        try:
            yield
        finally:
            self.unbind_worker(worker_run_id)

    def add(self, run_id: str, record: Record) -> None:
        with self._lock:
            records = self._runs.setdefault(run_id, {})
            transaction_id = record["transaction_id"]
            if transaction_id in records:
                raise ValueError(f"duplicate transaction_id in run {run_id!r}: {transaction_id!r}")
            sink = self._durable_sink
            if sink is not None:
                binding = self._worker_bindings.get(run_id)
                if binding is not None:
                    durable_run_id, durable_intent_id = binding
                    durable_worker_run_id = run_id
                else:
                    durable_run_id = run_id
                    durable_intent_id = str(record.get("intent_id") or "")
                    durable_worker_run_id = str(record.get("worker_run_id") or run_id)

                already_proxied = False
                get_fn = getattr(sink, "get", None)
                if callable(get_fn):
                    existing = get_fn(
                        run_id=durable_run_id,
                        worker_run_id=durable_worker_run_id,
                        transaction_id=transaction_id,
                    )
                    if existing is not None and getattr(existing, "source", None) == "proxy":
                        already_proxied = True

                if not already_proxied:
                    sink.append(
                        run_id=durable_run_id,
                        intent_id=durable_intent_id,
                        worker_run_id=durable_worker_run_id,
                        record=record,
                        source="tool",
                    )
            records[transaction_id] = record

    def get(self, run_id: str, transaction_id: str) -> Record | None:
        with self._lock:
            return self._runs.get(run_id, {}).get(transaction_id)

    def ids(self, run_id: str) -> list[str]:
        with self._lock:
            return list(self._runs.get(run_id, {}))

    def records(self, run_id: str) -> dict[str, Record]:
        """실행의 마스킹된 트랜잭션 사본을 반환한다."""
        with self._lock:
            return {
                transaction_id: mask_record(record)
                for transaction_id, record in self._runs.get(run_id, {}).items()
            }

    def export(self, run_id: str, path: Path) -> int:
        """마스킹한 레코드를 JSONL로 쓰고 개수를 반환한다. 기록이 없어도 빈 파일을 만든다."""
        with self._lock:
            records = list(self._runs.get(run_id, {}).values())
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as file:
            for record in records:
                file.write(json.dumps(mask_record(record), ensure_ascii=False) + "\n")
        return len(records)

    def discard(self, run_id: str) -> None:
        """끝난 실행의 레코드를 메모리에서 지운다."""
        with self._lock:
            self._runs.pop(run_id, None)
            self._worker_bindings.pop(run_id, None)


__all__ = [
    "MASK",
    "PointerError",
    "Record",
    "SCHEMA_VERSION",
    "TIMING_DEFINITION",
    "TransactionStore",
    "mask_record",
    "resolve_pointer",
]
