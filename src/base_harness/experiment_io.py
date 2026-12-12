"""단일 스냅샷 JSON 읽기와 경로별 오류 처리."""

from __future__ import annotations

import copy
import json
import math
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from base_harness.experiment_types import ExperimentConfig, ExperimentError
from base_harness.json_pairs import unique_object


# --------------------------------------------------------------------------- 검증 도우미
class _Reader:
    """한 파일에 대한 검증 도우미. 오류는 `<파일>: <JSON 경로>: <이유>` 형식이다."""

    def __init__(self, source: Path) -> None:
        self.source = source

    def fail(self, path: str, why: str) -> ExperimentError:
        return ExperimentError(f"{self.source}: {path}: {why}")

    def obj(
        self, value: Any, path: str, *, required: Sequence[str] = (), optional: Sequence[str] = ()
    ) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise self.fail(path, f"must be an object, got {_kind(value)}")
        allowed = set(required) | set(optional)
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise self.fail(
                path, f"unknown field(s) {unknown}; allowed: {sorted(allowed)} (no silent ignore)"
            )
        missing = [k for k in required if k not in value]
        if missing:
            raise self.fail(path, f"missing required field(s) {missing}")
        return value

    def string(
        self, value: Any, path: str, *, max_len: int = 4000, pattern: re.Pattern | None = None
    ) -> str:
        if not isinstance(value, str):
            raise self.fail(path, f"must be a string, got {_kind(value)}")
        if not value.strip():
            raise self.fail(path, "must not be blank")
        if len(value) > max_len:
            raise self.fail(path, f"must be at most {max_len} characters")
        if pattern is not None and not pattern.fullmatch(value):
            raise self.fail(path, f"{value!r} must match {pattern.pattern}")
        return value

    def integer(self, value: Any, path: str, lo: int, hi: int | None) -> int:
        if type(value) is not int:  # bool은 int의 하위 클래스이므로 type()으로 비교한다
            raise self.fail(path, f"must be an integer, got {_kind(value)}")
        if hi is None:  # 하한만 있는 항목
            if value < lo:
                raise self.fail(path, f"{value} is out of range (must be >= {lo})")
            return value
        if not lo <= value <= hi:
            raise self.fail(path, f"{value} is out of range [{lo}, {hi}]")
        return value

    def number(self, value: Any, path: str, lo: float, hi: float) -> float:
        if type(value) not in (int, float) or not math.isfinite(value):
            raise self.fail(path, f"must be a finite number, got {_kind(value)}")
        if not lo < value <= hi:
            raise self.fail(path, f"{value} is out of range ({lo}, {hi}]")
        return float(value)

    def boolean(self, value: Any, path: str) -> bool:
        if type(value) is not bool:
            raise self.fail(path, f"must be true or false, got {_kind(value)}")
        return value

    def strings(self, value: Any, path: str, *, min_items: int = 1) -> tuple[str, ...]:
        if not isinstance(value, list) or len(value) < min_items or len(value) > 50:
            raise self.fail(path, f"must be an array of {min_items}..50 strings")
        return tuple(self.string(v, f"{path}[{i}]", max_len=253) for i, v in enumerate(value))


def _kind(value: Any) -> str:
    return "null" if value is None else type(value).__name__


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    return unique_object(pairs, lambda key: ValueError(f"duplicate key {key!r}"))


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite number {name} is not allowed")


def load_experiment(
    path: str | Path,
    *,
    llm_admission: str | None = None,
    pentest_oracle_python: str | None = None,
    context_mode: str | None = None,
) -> ExperimentConfig:
    """JSON을 읽고 완전히 검증한다. 파일 읽기 외의 부작용(서버·네트워크·환경 읽기)은 없다.

    The keyword arguments are the command-line overrides (`--llm-admission`,
    `--pentest-oracle-python`, `--context-mode`); each replaces the JSON value before
    validation.
    """
    from base_harness.experiment_validation import _validate_experiment

    return _validate_experiment(
        *_read_experiment(path),
        llm_admission=llm_admission, pentest_oracle_python=pentest_oracle_python,
        context_mode=context_mode,
    )


def load_experiment_snapshot(path: str | Path) -> tuple[ExperimentConfig, Any]:
    """`load_experiment` plus the parsed raw document from the SAME single read of the file.

    Callers that also need the declarations as written (e.g. un-resolved provider routes) use
    this so the raw view and the validated configuration can never come from two revisions.
    """
    from base_harness.experiment_validation import _validate_experiment

    source, data = _read_experiment(path)
    raw = copy.deepcopy(data)
    return _validate_experiment(source, data), raw


def _read_experiment(path: str | Path) -> tuple[Path, Any]:
    """Read the file once and parse it: `(resolved source, parsed document)`."""
    source = Path(path).expanduser()
    try:
        text = source.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ExperimentError(f"{source}: experiment file not found") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ExperimentError(f"{source}: cannot read experiment file: {exc}") from None
    source = source.resolve()
    return source, _parse_experiment_json(source, text)


def _parse_experiment_json(source: Path, text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except ValueError as exc:  # JSONDecodeError 포함
        raise ExperimentError(f"{source}: invalid JSON: {exc}") from None
