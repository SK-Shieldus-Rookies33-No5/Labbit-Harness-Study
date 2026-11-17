"""BOLA 계획 Tool의 실제 결과를 소비하는 결정론적 ModelClient."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


@dataclass(frozen=True, slots=True)
class BolaCaseExecution:
    """계획의 case_id 하나를 실행하는 HTTP 수집 호출과 판정 호출."""

    request_calls: tuple[ToolCall, ...]
    verify_call: ToolCall


class BolaPlanLoopClient:
    """plan → HTTP 수집 → 판정 결과를 확인하며 사례별로 반복한다.

    LLM을 흉내 내는 고정 응답 목록이 아니다. 첫 호출에서는 계획 Tool만 요청하고,
    다음 호출부터는 대화에 실제로 추가된 Tool 결과를 확인해야만 상태를 전이한다.
    """

    _MODEL = "deterministic-bola-plan-loop"

    def __init__(
        self,
        *,
        plan_arguments: dict[str, Any],
        executions: Mapping[str, BolaCaseExecution],
    ) -> None:
        self._plan_arguments = plan_arguments
        self._executions = dict(executions)
        self._phase = "start"
        self._planned_ids: list[str] = []
        self._index = 0
        self._expected_call_ids: tuple[str, ...] = ()

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        del tools
        if self._phase == "start":
            self._phase = "await_plan"
            return self._calls(
                ToolCall("bola-plan", "bola_scan_plan", self._plan_arguments)
            )

        if self._phase == "await_plan":
            plan = self._tool_json(messages, "bola-plan", "bola_scan_plan")
            if plan is None:
                return self._stop(
                    "BOLA 계획 결과가 없거나 실패하여 대상 요청을 실행하지 않았습니다."
                )
            error = self._accept_plan(plan)
            if error:
                return self._stop(
                    "BOLA 계획을 적용할 수 없어 대상 요청을 실행하지 않았습니다: "
                    f"{error}"
                )
            return self._next_requests()

        if self._phase == "await_http":
            missing = self._missing_results(messages, self._expected_call_ids)
            if missing:
                return self._stop(
                    "HTTP 수집 결과가 모두 돌아오지 않아 다음 판정을 중단했습니다: "
                    + ", ".join(missing)
                )
            case_id = self._planned_ids[self._index]
            execution = self._executions[case_id]
            self._expected_call_ids = (execution.verify_call.id,)
            self._phase = "await_verify"
            return self._calls(execution.verify_call)

        if self._phase == "await_verify":
            missing = self._missing_results(messages, self._expected_call_ids)
            if missing:
                return self._stop(
                    "BOLA 판정 결과가 돌아오지 않아 다음 사례 실행을 중단했습니다: "
                    + ", ".join(missing)
                )
            self._index += 1
            return self._next_requests()

        return self._stop("BOLA 계획 기반 반복 점검을 완료했습니다.")

    def _accept_plan(self, plan: dict[str, Any]) -> str:
        if plan.get("profile") != "temporary-bola-scan-plan-v1":
            return "지원하지 않는 plan profile"
        if plan.get("origin") != str(self._plan_arguments["origin"]).rstrip("/"):
            return "계획의 origin이 요청한 대상과 다름"
        items = plan.get("automatic_read_cases")
        if not isinstance(items, list):
            return "automatic_read_cases가 배열이 아님"
        planned_ids: list[str] = []
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("case_id"), str):
                return "유효하지 않은 read case"
            case_id = item["case_id"]
            if case_id in planned_ids:
                return f"중복 case_id: {case_id}"
            if case_id not in self._executions:
                return f"관찰하지 않은 case_id: {case_id}"
            planned_ids.append(case_id)
        self._planned_ids = planned_ids
        return ""

    def _next_requests(self) -> ModelResponse:
        if self._index >= len(self._planned_ids):
            self._phase = "done"
            return self._stop("BOLA 계획 기반 반복 점검을 완료했습니다.")
        execution = self._executions[self._planned_ids[self._index]]
        self._expected_call_ids = tuple(call.id for call in execution.request_calls)
        self._phase = "await_http"
        return self._calls(*execution.request_calls)

    @staticmethod
    def _missing_results(messages: Sequence[Message], ids: tuple[str, ...]) -> list[str]:
        returned = {
            message.tool_call_id
            for message in messages
            if message.role == "tool" and message.tool_call_id
        }
        return [call_id for call_id in ids if call_id not in returned]

    @staticmethod
    def _tool_json(
        messages: Sequence[Message], call_id: str, tool_name: str
    ) -> dict[str, Any] | None:
        message = next(
            (
                item
                for item in reversed(messages)
                if item.role == "tool"
                and item.tool_call_id == call_id
                and item.name == tool_name
            ),
            None,
        )
        if message is None or f"[call_id={call_id} status=ok]" not in message.content:
            return None
        start = message.content.find("{")
        if start < 0:
            return None
        try:
            value, _ = json.JSONDecoder().raw_decode(message.content[start:])
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def _calls(self, *items: ToolCall) -> ModelResponse:
        return ModelResponse(
            Message("assistant", tool_calls=tuple(items)),
            FinishReason.TOOL_CALLS,
            model=self._MODEL,
        )

    def _stop(self, content: str) -> ModelResponse:
        self._phase = "done"
        return ModelResponse(
            Message("assistant", content),
            FinishReason.STOP,
            model=self._MODEL,
        )
