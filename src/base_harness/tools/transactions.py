"""HTTP 트랜잭션 저장소: 도구가 주고받은 요청·응답 원본을 실행 단위로 보관한다.

레코드는 day2 "공통 수집 레코드"(proposal-2)의 부분집합이다. `transaction_id`는 그 요청을
보낸 도구 호출의 call_id와 같아서, 판정 → 이벤트 로그 → HTTP 원본을 하나의 id로 잇는다.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from threading import Lock
from typing import Any

SCHEMA_VERSION = "base-harness-tx-1"
TIMING_DEFINITION = (
    "요청 전송 시작부터 응답 본문 수신 완료(또는 수신 상한 도달)까지의 클라이언트 측 시간. "
    "서버 처리 시간이나 네트워크 RTT가 아니다."
)
_SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
MASK = "[masked]"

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


def mask_record(record: Record) -> Record:
    """내보내기용 사본: 자격 증명 헤더 값을 가린다. Set-Cookie는 속성만 남긴다."""
    masked = copy.deepcopy(record)
    for section in ("request", "response"):
        for header in (masked.get(section) or {}).get("headers", []):
            name = header["name"].lower()
            if name in _SECRET_HEADERS:
                header["value"] = MASK
            elif name == "set-cookie":
                cookie_name, _, rest = header["value"].partition("=")
                _, separator, attributes = rest.partition(";")
                header["value"] = f"{cookie_name}={MASK}{separator}{attributes}"
    return masked


class TransactionStore:
    """실행(run_id)별 트랜잭션 보관소. 하네스 인스턴스 하나가 소유한다."""

    def __init__(self) -> None:
        self._runs: dict[str, dict[str, Record]] = {}
        self._lock = Lock()

    def add(self, run_id: str, record: Record) -> None:
        with self._lock:
            records = self._runs.setdefault(run_id, {})
            transaction_id = record["transaction_id"]
            if transaction_id in records:
                raise ValueError(f"duplicate transaction_id in run {run_id!r}: {transaction_id!r}")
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
