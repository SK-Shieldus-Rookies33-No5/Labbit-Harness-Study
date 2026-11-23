"""실행 결과의 JSON과 Markdown 파일을 함께 저장한다."""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from base_harness.types import RunResult

from .json_reporter import JsonReporter
from .markdown_reporter import MarkdownReporter


def _stored_transactions(path: Path | None, run_id: str) -> dict[str, Mapping[str, Any]]:
    if path is None:
        return {}
    records: dict[str, Mapping[str, Any]] = {}
    try:
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict) or record.get("run_id") != run_id:
                    continue
                transaction_id = record.get("transaction_id")
                if isinstance(transaction_id, str) and transaction_id:
                    records[transaction_id] = record
    except OSError:
        return {}
    return records


def write_reports(
    result: RunResult, out_dir: Path, *, transactions_path: Path | None = None,
    include_json: bool = True,
) -> dict[str, Path]:
    """보고서 디렉터리를 만들고 형식별 경로를 반환한다."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": out_dir / f"{result.run_id}.json",
        "markdown": out_dir / f"{result.run_id}.md",
    }
    if include_json:
        paths["json"].write_text(JsonReporter().render(result), encoding="utf-8")
    else:
        del paths["json"]
    transactions = _stored_transactions(transactions_path, result.run_id)
    paths["markdown"].write_text(
        MarkdownReporter().render(result, transactions), encoding="utf-8"
    )
    return paths
