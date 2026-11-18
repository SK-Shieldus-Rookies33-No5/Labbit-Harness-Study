"""바이트 한도를 지키는 UTF-8 파일 조회 도구를 제공한다."""

from pathlib import Path
from typing import Any

from base_harness.types import ToolContext, ToolOutput, ToolSpec


def read_file_tool() -> ToolSpec:
    """정책 검사 후 사용할 읽기 전용 파일 도구를 만든다."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> str | ToolOutput:
        try:
            with Path(arguments["path"]).open("rb") as file:
                return file.read(arguments.get("max_bytes", 65536)).decode(
                    "utf-8", errors="replace"
                )
        except OSError as exc:
            return ToolOutput(f"file read failed: {type(exc).__name__}: {exc}", is_error=True)

    return ToolSpec(
        name="read_file",
        description="Read a UTF-8 file within the permitted path scope.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "max_bytes": {
                    "type": "integer",
                    "default": 65536,
                    "minimum": 1,
                    "maximum": 1048576,
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        handler=handler,
        path_params=("path",),
    )
