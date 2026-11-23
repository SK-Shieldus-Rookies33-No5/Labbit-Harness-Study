"""운영자가 정한 파일 다운로드 케이스의 GET 요청 계획을 반환한다."""

import json
from typing import Any

from base_harness.prompts import load_prompt
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .case import TraversalCase


def file_download_plan_tool(case: TraversalCase) -> ToolSpec:
    """검증된 케이스의 순서 있는 요청 목록을 읽기 전용으로 제공한다."""

    if not isinstance(case, TraversalCase):
        raise ValueError("A validated TraversalCase is required")

    def handler(arguments: dict[str, Any], _context: ToolContext) -> ToolOutput:
        if arguments:
            return ToolOutput("This plan takes no arguments", is_error=True)
        requests = case.plan()
        for request in requests:
            if case.request_headers:
                request["headers"] = dict(case.request_headers)
        return ToolOutput(
            json.dumps(
                {
                    "case_id": case.case_id,
                    "target": case.baseline_url,
                    "requests": requests,
                    "instructions": (
                        "Role is plan metadata. Only public GET request fields are included."
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="file_download_plan",
        description=load_prompt("tools/file_download_plan/description.md"),
        parameters={"type": "object", "properties": {}, "additionalProperties": False},
        handler=handler,
    )
