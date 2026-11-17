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


def _client() -> BolaPlanLoopClient:
    return BolaPlanLoopClient(
        plan_arguments={
            "origin": "https://t",
            "with_bystander": False,
            "cases": [],
        },
        executions={"read-1": _execution(1), "read-2": _execution(2)},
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


def test_plan_result_controls_case_order_and_each_result_advances_loop() -> None:
    client = _client()
    messages: list[Message] = []

    first = client.complete(messages, [])
    assert [call.name for call in first.message.tool_calls] == ["bola_scan_plan"]

    plan = {
        "profile": "temporary-bola-scan-plan-v1",
        "origin": "https://t",
        "automatic_read_cases": [{"case_id": "read-2"}, {"case_id": "read-1"}],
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

    messages.append(_tool_message("verify-2", "bola_verify_case"))
    fourth = client.complete(messages, [])
    assert [call.id for call in fourth.message.tool_calls] == [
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
        "profile": "temporary-bola-scan-plan-v1",
        "origin": "https://t",
        "automatic_read_cases": [{"case_id": "not-observed"}],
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
        "profile": "temporary-bola-scan-plan-v1",
        "origin": "https://t",
        "automatic_read_cases": [{"case_id": "read-1"}],
    }
    messages = [_tool_message("bola-plan", "bola_scan_plan", json.dumps(plan))]
    requests = client.complete(messages, [])
    messages.append(_tool_message(requests.message.tool_calls[0].id, "http_request"))

    stopped = client.complete(messages, [])
    assert stopped.finish_reason is FinishReason.STOP
    assert "모두 돌아오지 않아" in stopped.message.content
    assert not stopped.message.tool_calls
