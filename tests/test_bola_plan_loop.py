"""BOLA 임시 계획이 실제 실행 순서와 반복을 제어하는지 검증한다."""

import json

from base_harness.model.bola_plan_loop import BolaCaseExecution, BolaPlanLoopClient
from base_harness.types import FinishReason, Message, ToolCall


def _execution(number: int) -> BolaCaseExecution:
    return BolaCaseExecution(
        request_calls=(
            ToolCall(f"http-{number}-owner", "http_request", {"url": f"https://t/{number}"}),
            ToolCall(f"http-{number}-cross", "http_request", {"url": f"https://t/{number}"}),
        ),
        verify_call=ToolCall(
            f"verify-{number}",
            "bola_verify_case",
            {"transaction_ids": [f"http-{number}-owner", f"http-{number}-cross"]},
        ),
    )


def _client(progress=None) -> BolaPlanLoopClient:
    return BolaPlanLoopClient(
        plan_arguments={
            "origin": "https://t",
            "with_bystander": False,
            "cases": [],
        },
        executions={"read-1": _execution(1), "read-2": _execution(2)},
        progress=progress,
    )


def _tool_message(call_id: str, name: str, content: str = "{}") -> Message:
    return Message(
        "tool",
        f"[call_id={call_id} status=ok]\n"
        "<<<UNTRUSTED_TOOL_OUTPUT boundary>>>\n"
        f"{content}\n"
        "<<<END_UNTRUSTED_TOOL_OUTPUT boundary>>>",
        tool_call_id=call_id,
        name=name,
    )


def _blocked_tool_message(call_id: str, name: str) -> Message:
    return Message(
        "tool",
        f"[call_id={call_id} status=blocked]\nuser declined this exact write call",
        tool_call_id=call_id,
        name=name,
    )


def test_plan_result_controls_case_order_and_each_result_advances_loop() -> None:
    client = _client()
    messages: list[Message] = []

    first = client.complete(messages, [])
    assert [call.name for call in first.message.tool_calls] == ["bola_scan_plan"]

    plan = {
        "profile": "temporary-bola-replan-v2",
        "origin": "https://t",
        "automatic_read_cases": [{"case_id": "read-2"}, {"case_id": "read-1"}],
        "approval_required_write_cases": [],
        "completed_case_ids": [],
        "decision": "continue",
        "next_case": {"case_id": "read-2"},
    }
    messages.append(_tool_message("bola-plan", "bola_scan_plan", json.dumps(plan)))
    second = client.complete(messages, [])
    assert [call.id for call in second.message.tool_calls] == [
        "http-2-owner",
        "http-2-cross",
    ]

    messages.extend(
        _tool_message(call.id, call.name) for call in second.message.tool_calls
    )
    third = client.complete(messages, [])
    assert [call.id for call in third.message.tool_calls] == ["verify-2"]

    messages.append(
        _tool_message(
            "verify-2",
            "bola_verify_case",
            json.dumps({"verdict": "PASS", "reason_code": "DENIED"}),
        )
    )
    fourth = client.complete(messages, [])
    assert [call.id for call in fourth.message.tool_calls] == ["bola-replan-1"]
    assert fourth.message.tool_calls[0].arguments["completed_case_ids"] == ["read-2"]
    assert fourth.message.tool_calls[0].arguments["last_result"] == {
        "case_id": "read-2",
        "verdict": "PASS",
        "reason_code": "DENIED",
    }

    replan = {
        **plan,
        "completed_case_ids": ["read-2"],
        "next_case": {"case_id": "read-1"},
    }
    messages.append(
        _tool_message("bola-replan-1", "bola_scan_plan", json.dumps(replan))
    )
    fifth = client.complete(messages, [])
    assert [call.id for call in fifth.message.tool_calls] == [
        "http-1-owner",
        "http-1-cross",
    ]


def test_failed_or_unknown_plan_never_sends_target_request() -> None:
    missing = _client()
    missing.complete([], [])
    stopped = missing.complete([], [])
    assert stopped.finish_reason is FinishReason.STOP
    assert not stopped.message.tool_calls

    unknown = _client()
    unknown.complete([], [])
    plan = {
        "profile": "temporary-bola-replan-v2",
        "origin": "https://t",
        "automatic_read_cases": [{"case_id": "not-observed"}],
        "approval_required_write_cases": [],
        "completed_case_ids": [],
        "decision": "continue",
        "next_case": {"case_id": "not-observed"},
    }
    stopped = unknown.complete(
        [_tool_message("bola-plan", "bola_scan_plan", json.dumps(plan))], []
    )
    assert stopped.finish_reason is FinishReason.STOP
    assert "관찰하지 않은" in stopped.message.content


def test_loop_waits_for_every_http_result_before_verifier() -> None:
    client = _client()
    client.complete([], [])
    plan = {
        "profile": "temporary-bola-replan-v2",
        "origin": "https://t",
        "automatic_read_cases": [{"case_id": "read-1"}],
        "approval_required_write_cases": [],
        "completed_case_ids": [],
        "decision": "continue",
        "next_case": {"case_id": "read-1"},
    }
    messages = [_tool_message("bola-plan", "bola_scan_plan", json.dumps(plan))]
    requests = client.complete(messages, [])
    messages.append(_tool_message(requests.message.tool_calls[0].id, "http_request"))

    stopped = client.complete(messages, [])
    assert stopped.finish_reason is FinishReason.STOP
    assert "모두 돌아오지 않아" in stopped.message.content
    assert not stopped.message.tool_calls


def test_progress_exposes_plan_collection_verdict_and_next_iteration() -> None:
    progress: list[str] = []
    client = _client(progress.append)
    client.complete([], [])
    plan = {
        "profile": "temporary-bola-replan-v2",
        "origin": "https://t",
        "automatic_read_cases": [
            {
                "case_id": "read-1",
                "method": "GET",
                "endpoint": "https://t/accounts/{object_id}",
            }
        ],
        "approval_required_write_cases": [],
        "prohibited_delete_cases": [],
        "completed_case_ids": [],
        "decision": "continue",
        "next_case": {
            "case_id": "read-1",
            "method": "GET",
            "endpoint": "https://t/accounts/{object_id}",
        },
        "last_result_interpretation": "초기 계획",
    }
    messages = [_tool_message("bola-plan", "bola_scan_plan", json.dumps(plan))]
    requests = client.complete(messages, [])
    messages.extend(_tool_message(call.id, call.name) for call in requests.message.tool_calls)
    verifier = client.complete(messages, [])
    finding = {"verdict": "PASS", "reason_code": "BOLA_CASE_DENIED_IN_SCOPE"}
    messages.append(
        _tool_message(verifier.message.tool_calls[0].id, "bola_verify_case", json.dumps(finding))
    )
    replan_call = client.complete(messages, [])
    completed = {
        **plan,
        "completed_case_ids": ["read-1"],
        "decision": "complete",
        "next_case": None,
        "last_result_interpretation": "모든 자동 읽기 사례의 판정 완료",
    }
    messages.append(
        _tool_message(
            replan_call.message.tool_calls[0].id,
            "bola_scan_plan",
            json.dumps(completed),
        )
    )
    client.complete(messages, [])

    assert progress == [
        "[PLAN] 자동 읽기 1건 / 승인 필요 변경 0건 / 자동 금지 삭제 0건",
        "[REPLAN 0] 초기 계획",
        "[LOOP 1/1] GET https://t/accounts/{object_id} → 기준선·교차 요청",
        "[LOOP 1/1] HTTP 결과 2건 수집 완료 → Verifier 실행",
        "[LOOP 1/1] 판정 완료: PASS / BOLA_CASE_DENIED_IN_SCOPE → Planner 재호출",
        "[REPLAN 1] 모든 자동 읽기 사례의 판정 완료",
        "[LOOP 종료] BOLA 재계획 기반 반복 점검을 완료했습니다.",
    ]


def test_declined_write_is_reviewed_and_replanned_without_verifier() -> None:
    execution = BolaCaseExecution(
        request_calls=(
            ToolCall(
                "write-cross",
                "http_send",
                {"url": "https://t/accounts/a", "method": "PATCH"},
            ),
        ),
        verify_call=ToolCall("write-verify", "bola_verify_case", {}),
    )
    client = BolaPlanLoopClient(
        plan_arguments={"origin": "https://t", "with_bystander": False, "cases": []},
        executions={"write-1": execution},
    )
    client.complete([], [])
    plan = {
        "profile": "temporary-bola-replan-v2",
        "origin": "https://t",
        "automatic_read_cases": [],
        "approval_required_write_cases": [
            {
                "case_id": "write-1",
                "mode": "approval_required",
                "method": "PATCH",
                "endpoint": "https://t/accounts/{object_id}",
            }
        ],
        "completed_case_ids": [],
        "decision": "continue",
        "next_case": {
            "case_id": "write-1",
            "mode": "approval_required",
            "method": "PATCH",
            "endpoint": "https://t/accounts/{object_id}",
        },
    }
    requests = client.complete(
        [_tool_message("bola-plan", "bola_scan_plan", json.dumps(plan))], []
    )
    response = client.complete(
        [_blocked_tool_message(requests.message.tool_calls[0].id, "http_send")], []
    )

    assert [call.id for call in response.message.tool_calls] == ["bola-replan-1"]
    arguments = response.message.tool_calls[0].arguments
    assert arguments["completed_case_ids"] == ["write-1"]
    assert arguments["last_result"] == {
        "case_id": "write-1",
        "verdict": "REVIEW",
        "reason_code": "WRITE_APPROVAL_DECLINED",
    }
    assert client.skipped_write_cases == ["write-1"]
