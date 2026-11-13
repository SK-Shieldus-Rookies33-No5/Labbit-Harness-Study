"""이벤트 데이터를 JSON으로 변환하고 공통 레코드를 만든다."""

import sys
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import fields, is_dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any


def _safe_repr(value: Any) -> str:
    try:
        return repr(value)
    except Exception:
        return "<unrepresentable>"


def to_jsonable(value: Any) -> Any:
    """중첩 값과 알 수 없는 객체를 JSON 호환 값으로 바꾼다."""
    try:
        if isinstance(value, Enum):
            return to_jsonable(value.value)
        if value is None or isinstance(value, (str, int, float, bool)):
            return value
        if isinstance(value, Path):
            return str(value)
        if is_dataclass(value) and not isinstance(value, type):
            return {field.name: to_jsonable(getattr(value, field.name)) for field in fields(value)}
        if isinstance(value, Mapping):
            return {str(to_jsonable(key)): to_jsonable(item) for key, item in value.items()}
        if isinstance(value, (set, frozenset)):
            items = [to_jsonable(item) for item in value]
            try:
                return sorted(items)
            except TypeError:
                return sorted(items, key=_safe_repr)
        if isinstance(value, (list, tuple)):
            return [to_jsonable(item) for item in value]
    except Exception:
        return _safe_repr(value)
    return _safe_repr(value)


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
