"""Verifier 결과마다 BOLA Plan Tool을 다시 호출하는 결정론적 ModelClient."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


@dataclass(frozen=True, slots=True)
class BolaCaseExecution:
    """계획의 case_id 하나를 실행하는 HTTP 수집 호출과 판정 호출."""

    request_calls: tuple[ToolCall, ...]
    verify_call: ToolCall


class BolaPlanLoopClient:
    """plan → HTTP → verify → replan을 사례별로 반복한다.

    LLM을 흉내 내는 고정 응답 목록이 아니다. 첫 호출에서는 계획 Tool만 요청하고,
    다음 호출부터는 대화에 실제로 추가된 Tool 결과를 확인해야만 상태를 전이한다.
    """

    _MODEL = "deterministic-bola-replan-loop"

    def __init__(
        self,
        *,
        plan_arguments: dict[str, Any],
        executions: Mapping[str, BolaCaseExecution],
        progress: Callable[[str], None] | None = None,
    ) -> None:
        self._plan_arguments = plan_arguments
        self._executions = dict(executions)
        self._phase = "start"
        self._completed_ids: list[str] = []
        self._current_case_id = ""
        self._plan_call_id = ""
        self._expected_call_ids: tuple[str, ...] = ()
        self._planned_cases: dict[str, dict[str, Any]] = {}
        self._total_cases = 0
        self.skipped_write_cases: list[str] = []
        self._progress = progress
        self._stop_message = ""

    @property
    def completed_case_ids(self) -> tuple[str, ...]:
        """실제로 HTTP 수집과 판정 단계까지 진행한 사례 ID."""
        return tuple(self._completed_ids)

    @property
    def stop_message(self) -> str:
        """루프가 끝난 실제 사유. 보고서가 계획 후보를 실행 완료로 오인하지 않게 한다."""
        return self._stop_message

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        del tools
        if self._phase == "start":
            return self._request_plan()

        if self._phase == "await_plan":
            plan = self._tool_json(messages, self._plan_call_id, "bola_scan_plan")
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
            if not self._completed_ids:
                write_count = plan.get("approval_required_write_count")
                if not isinstance(write_count, int):
                    write_count = len(plan.get("approval_required_write_cases", []))
                delete_count = plan.get("prohibited_delete_count")
                if not isinstance(delete_count, int):
                    delete_count = len(plan.get("prohibited_delete_cases", []))
                self._notify(
                    "[PLAN] "
                    f"자동 읽기 {self._total_cases}건 / "
                    f"승인 필요 변경 {write_count}건 / "
                    f"자동 금지 삭제 {delete_count}건"
                )
            self._notify(
                f"[REPLAN {len(self._completed_ids)}] "
                f"{plan.get('last_result_interpretation', '계획 해석 없음')}"
            )
            decision = plan.get("decision")
            if decision == "complete":
                return self._stop("BOLA 재계획 기반 반복 점검을 완료했습니다.")
            if decision == "halt":
                return self._stop("Planner가 판정 오류를 확인하여 후속 요청을 중단했습니다.")
            return self._next_requests()

        if self._phase == "await_http":
            missing = self._missing_results(messages, self._expected_call_ids)
            if missing:
                return self._stop(
                    "HTTP 수집 결과가 모두 돌아오지 않아 다음 판정을 중단했습니다: "
                    + ", ".join(missing)
                )
            execution = self._executions[self._current_case_id]
            statuses = {
                call_id: self._tool_status(messages, call_id)
                for call_id in self._expected_call_ids
            }
            case = self._planned_cases[self._current_case_id]
            if case.get("mode") == "approval_required" and "blocked" in statuses.values():
                self.skipped_write_cases.append(self._current_case_id)
                self._notify(
                    f"[LOOP {len(self._completed_ids) + 1}/{self._total_cases}] "
                    "쓰기 승인이 거부되거나 차단되어 REVIEW로 넘기고 재계획"
                )
                self._completed_ids.append(self._current_case_id)
                return self._request_plan(
                    {
                        "case_id": self._current_case_id,
                        "verdict": "REVIEW",
                        "reason_code": "WRITE_APPROVAL_DECLINED",
                    }
                )
            self._notify(
                f"[LOOP {len(self._completed_ids) + 1}/{self._total_cases}] "
                f"HTTP 결과 {len(self._expected_call_ids)}건 수집 완료 → Verifier 실행"
            )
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
            result = self._tool_json(messages, self._expected_call_ids[0], "bola_verify_case")
            if result is None:
                outcome = "Verifier 오류 또는 비정형 결과"
                last_result = {
                    "case_id": self._current_case_id,
                    "verdict": "ERROR",
                    "reason_code": "VERIFIER_RESULT_ERROR",
                }
            else:
                outcome = (
                    f"{result.get('verdict', 'UNKNOWN')} / "
                    f"{result.get('reason_code', '사유 코드 없음')}"
                )
                verdict = str(result.get("verdict", "ERROR"))
                last_result = {
                    "case_id": self._current_case_id,
                    "verdict": verdict
                    if verdict in {"PASS", "FAIL", "REVIEW"}
                    else "ERROR",
                    "reason_code": str(result.get("reason_code", "VERIFIER_RESULT_ERROR")),
                }
            self._notify(
                f"[LOOP {len(self._completed_ids) + 1}/{self._total_cases}] "
                f"판정 완료: {outcome} → Planner 재호출"
            )
            self._completed_ids.append(self._current_case_id)
            return self._request_plan(last_result)

        return self._stop("BOLA 재계획 기반 반복 점검을 완료했습니다.")

    def _accept_plan(self, plan: dict[str, Any]) -> str:
        if plan.get("profile") != "temporary-bola-replan-v2":
            return "지원하지 않는 plan profile"
        if plan.get("origin") != str(self._plan_arguments["origin"]).rstrip("/"):
            return "계획의 origin이 요청한 대상과 다름"
        reads = plan.get("automatic_read_count")
        writes = plan.get("approval_required_write_count")
        compact_counts = isinstance(reads, int) and not isinstance(reads, bool)
        compact_counts &= isinstance(writes, int) and not isinstance(writes, bool)
        if not compact_counts:
            read_cases = plan.get("automatic_read_cases")
            write_cases = plan.get("approval_required_write_cases")
            if not isinstance(read_cases, list) or not isinstance(write_cases, list):
                return "Planner의 read/write 사례 목록 또는 개수가 유효하지 않음"
            items = [*read_cases, *write_cases]
            planned_ids: list[str] = []
            for item in items:
                if not isinstance(item, dict) or not isinstance(item.get("case_id"), str):
                    return "유효하지 않은 BOLA case"
                case_id = item["case_id"]
                if case_id in planned_ids:
                    return f"중복 case_id: {case_id}"
                if case_id not in self._executions:
                    return f"관찰하지 않은 case_id: {case_id}"
                planned_ids.append(case_id)
                self._planned_cases[case_id] = item
            self._total_cases = len(planned_ids)
            if plan.get("completed_case_ids") != self._completed_ids:
                return "Planner의 완료 사례 목록이 실행 기록과 다름"
        else:
            self._total_cases = reads + writes
            if self._total_cases != len(self._executions):
                return "Planner 사례 개수와 관찰된 실행 목록이 다름"
            if plan.get("revision") != len(self._completed_ids):
                return "Planner revision과 실제 완료 사례 개수가 다름"
        if compact_counts and (
            not isinstance(reads, int)
            or isinstance(reads, bool)
            or reads < 0
            or not isinstance(writes, int)
            or isinstance(writes, bool)
            or writes < 0
        ):
            return "Planner의 read/write 사례 개수가 유효하지 않음"
        decision = plan.get("decision")
        if decision not in {"continue", "complete", "halt"}:
            return "유효하지 않은 Planner decision"
        next_case = plan.get("next_case")
        if decision == "continue":
            if not isinstance(next_case, dict) or not isinstance(next_case.get("case_id"), str):
                return "continue 계획에 next_case가 없음"
            case_id = next_case["case_id"]
            if case_id in self._completed_ids:
                return f"이미 완료한 case_id를 다시 선택함: {case_id}"
            if case_id not in self._executions:
                return f"관찰하지 않은 next case_id: {case_id}"
            self._current_case_id = case_id
            self._planned_cases[case_id] = next_case
        elif next_case is not None:
            return "종료 계획에 next_case가 포함됨"
        return ""

    def _next_requests(self) -> ModelResponse:
        execution = self._executions[self._current_case_id]
        case = self._planned_cases[self._current_case_id]
        self._notify(
            f"[LOOP {len(self._completed_ids) + 1}/{self._total_cases}] "
            f"{case.get('method', '?')} {case.get('endpoint', '?')} → 기준선·교차 요청"
        )
        self._expected_call_ids = tuple(call.id for call in execution.request_calls)
        self._phase = "await_http"
        return self._calls(*execution.request_calls)

    def _request_plan(self, last_result: dict[str, str] | None = None) -> ModelResponse:
        revision = len(self._completed_ids)
        self._plan_call_id = "bola-plan" if revision == 0 else f"bola-replan-{revision}"
        arguments = {
            **self._plan_arguments,
            "completed_case_ids": list(self._completed_ids),
        }
        if last_result is not None:
            arguments["last_result"] = last_result
        self._phase = "await_plan"
        return self._calls(ToolCall(self._plan_call_id, "bola_scan_plan", arguments))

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

    @staticmethod
    def _tool_status(messages: Sequence[Message], call_id: str) -> str:
        message = next(
            (
                item
                for item in reversed(messages)
                if item.role == "tool" and item.tool_call_id == call_id
            ),
            None,
        )
        if message is None:
            return "missing"
        marker = f"[call_id={call_id} status="
        start = message.content.find(marker)
        if start < 0:
            return "unknown"
        start += len(marker)
        end = message.content.find("]", start)
        return message.content[start:end] if end >= 0 else "unknown"

    def _calls(self, *items: ToolCall) -> ModelResponse:
        return ModelResponse(
            Message("assistant", tool_calls=tuple(items)),
            FinishReason.TOOL_CALLS,
            model=self._MODEL,
        )

    def _stop(self, content: str) -> ModelResponse:
        self._phase = "done"
        self._stop_message = content
        self._notify(f"[LOOP 종료] {content}")
        return ModelResponse(
            Message("assistant", content),
            FinishReason.STOP,
            model=self._MODEL,
        )

    def _notify(self, message: str) -> None:
        if self._progress is None:
            return
        try:
            self._progress(message)
        except Exception:
            # 진행 표시 실패가 점검과 증거 수집을 중단시키면 안 된다.
            return
