"""여러 내부 Worker의 산출물을 사용자 실행 단위 파일로 합친다."""

from __future__ import annotations

import json
from pathlib import Path


def consolidate_worker_artifacts(
    *,
    primary_events: Path,
    primary_transactions: Path,
    secondary_events: Path,
    secondary_transactions: Path,
    redundant_reports: tuple[Path, ...] = (),
) -> None:
    """보조 Worker의 JSONL 증거를 주 실행에 합치고 중간 산출물을 제거한다.

    먼저 두 파일의 모든 줄이 JSON 객체인지 확인하므로, 손상된 파일 때문에 원본 증거를
    삭제하지 않는다. 서로 다른 내부 run_id는 추적성을 위해 그대로 보존한다.
    """

    event_lines = (*_validated_lines(primary_events), *_validated_lines(secondary_events))
    transaction_lines = (
        *_validated_lines(primary_transactions),
        *_validated_lines(secondary_transactions),
    )
    _write_jsonl(primary_events, event_lines)
    _write_jsonl(primary_transactions, transaction_lines)
    secondary_events.unlink()
    secondary_transactions.unlink()
    for path in redundant_reports:
        path.unlink(missing_ok=True)


def _write_jsonl(path: Path, lines: tuple[str, ...]) -> None:
    merged = "\n".join(lines)
    path.write_text(merged + ("\n" if merged else ""), encoding="utf-8")


def _validated_lines(path: Path) -> tuple[str, ...]:
    lines = tuple(line for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    for line_number, line in enumerate(lines, 1):
        try:
            document = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"손상된 JSONL: {path}:{line_number}: {exc.msg}") from exc
        if not isinstance(document, dict):
            raise ValueError(f"JSONL 레코드는 객체여야 합니다: {path}:{line_number}")
    return lines
