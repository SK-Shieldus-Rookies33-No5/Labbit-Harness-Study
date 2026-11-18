"""사전 구성한 합성 관찰을 테스트 실행에 제공한다."""

import json
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from base_harness.prompts import load_prompt
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .verdict import XssObservationStore


def xss_browser_fixture_tool(
    fixtures: Mapping[str, Mapping[str, Any]],
    *,
    observation_store: XssObservationStore | None = None,
) -> ToolSpec:
    """명시적으로 등록한 fixture의 불리언 관찰만 모델에 전달한다."""
    if not isinstance(fixtures, Mapping):
        raise ValueError("fixtures must be a mapping")
    observations = {}
    for fixture_id, fixture in fixtures.items():
        if not isinstance(fixture_id, str) or not fixture_id:
            raise ValueError("fixture_id must be a non-empty string")
        if not isinstance(fixture, Mapping):
            raise ValueError("fixture must be a mapping")
        executed = fixture.get("probe_executed")
        if type(executed) is not bool:
            raise ValueError("probe_executed must be a boolean")
        observations[fixture_id] = deepcopy(dict(fixture))

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        fixture_id = arguments["fixture_id"]
        if fixture_id not in observations:
            return ToolOutput("Unknown synthetic browser fixture", is_error=True)
        if observation_store is not None:
            try:
                observation_store.add(
                    context.run_id,
                    context.call_id,
                    {**observations[fixture_id], "source_kind": "synthetic_browser_fixture"},
                )
            except ValueError:
                return ToolOutput("Duplicate synthetic browser observation", is_error=True)
        return ToolOutput(
            json.dumps(
                {
                    "source_kind": "synthetic_browser_fixture",
                    "observation_call_id": context.call_id,
                    "probe_executed": observations[fixture_id]["probe_executed"],
                    "xss_verdict": "REVIEW",
                }
            ),
            synthetic=True,
        )

    return ToolSpec(
        name="xss_browser_fixture",
        description=load_prompt("tools/xss_browser_fixture/description.md"),
        parameters={
            "type": "object",
            "properties": {"fixture_id": {"type": "string", "minLength": 1}},
            "required": ["fixture_id"],
            "additionalProperties": False,
        },
        handler=handler,
    )
