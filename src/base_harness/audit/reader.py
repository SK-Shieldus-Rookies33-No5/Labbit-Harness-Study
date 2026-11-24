"""충돌로 잘린 마지막 레코드를 허용하는 JSONL 읽기."""

import json
from pathlib import Path
from typing import Any

from base_harness.redaction import sanitize_output


def read_events(path: Path) -> list[dict[str, Any]]:
    """빈 줄은 건너뛰고 마지막 미완성 줄만 무시한다."""
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    records: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            records.append(sanitize_output(json.loads(line)))
        except json.JSONDecodeError:
            if index != len(lines) - 1 or line.endswith(("\n", "\r")):
                raise
    return records
