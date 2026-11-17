"""이벤트 데이터를 JSON으로 변환하고 공통 레코드를 만든다."""

import sys
from contextlib import suppress
from datetime import UTC, datetime

from base_harness.types import to_jsonable

__all__ = ["timestamp", "to_jsonable", "utc_now", "warn"]


def utc_now() -> datetime:
    return datetime.now(UTC)


def timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def warn() -> None:
    """로깅 실패를 한 줄로 알리며 stderr 실패도 전파하지 않는다."""
    with suppress(Exception):
        print("warning: event log could not emit record", file=sys.stderr)
