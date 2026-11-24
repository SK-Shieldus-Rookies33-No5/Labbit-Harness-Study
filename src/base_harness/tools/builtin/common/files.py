"""바이트 한도를 지키는 UTF-8 파일 조회 도구를 제공한다."""

import codecs
import json
from pathlib import Path
from typing import Any

from base_harness.types import ToolContext, ToolOutput, ToolSpec


def read_file_tool(*, max_output_chars: int | None = None) -> ToolSpec:
    """정책 검사 후 사용할 읽기 전용 파일 도구를 만든다."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> str | ToolOutput:
        offset = arguments.get("offset", 0)
        size = arguments.get("max_bytes", 65536)
        if max_output_chars is not None:
            # JSON may escape one input byte as six characters. Reserve space for
            # the envelope so the executor cannot truncate the page or its cursor.
            size = min(size, (max_output_chars - 96) // 6)
            if size < 1:
                return ToolOutput("Output limit too small for a file page", is_error=True)
        try:
            with Path(arguments["path"]).open("rb") as file:
                prefix = min(offset, 3)
                file.seek(offset - prefix)
                decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                # Restore an unfinished UTF-8 sequence from the previous page.
                decoder.decode(file.read(prefix))
                data = file.read(size + 1)
                more = len(data) > size
                text = decoder.decode(data[:size], final=not more) if data else ""
                return json.dumps({
                    "truncated": more, "next_offset": offset + size if more else None,
                    "text": text,
                }, ensure_ascii=False)
        except OSError as exc:
            return ToolOutput(f"file read failed: {type(exc).__name__}: {exc}", is_error=True)

    return ToolSpec(
        name="read_file",
        description="Read a UTF-8 file page. While truncated, pass next_offset as the byte offset.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "offset": {"type": "integer", "default": 0, "minimum": 0, "maximum": 2**63 - 1},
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
