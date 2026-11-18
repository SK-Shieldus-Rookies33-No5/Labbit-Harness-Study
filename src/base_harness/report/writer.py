"""실행 결과의 JSON과 Markdown 파일을 함께 저장한다."""

from pathlib import Path

from base_harness.types import RunResult

from .json_reporter import JsonReporter
from .markdown_reporter import MarkdownReporter


def write_reports(
    result: RunResult, out_dir: Path, *, include_json: bool = True
) -> dict[str, Path]:
    """보고서 디렉터리를 만들고 형식별 경로를 반환한다."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"markdown": out_dir / f"{result.run_id}.md"}
    if include_json:
        paths["json"] = out_dir / f"{result.run_id}.json"
        paths["json"].write_text(JsonReporter().render(result), encoding="utf-8")
    paths["markdown"].write_text(MarkdownReporter().render(result), encoding="utf-8")
    return paths
