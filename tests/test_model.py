"""네트워크 없이 모델 변환, 재시도와 오프라인 호출 계약을 검증한다."""

from __future__ import annotations

import json
import secrets
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

import httpx
import openai
import pytest
from openai.types.chat import ChatCompletion

from base_harness.config import ModelConfig
from base_harness.errors import ModelError
from base_harness.model import OpenAICompatClient, ScriptedClient
from base_harness.protocols import ModelClient
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


def completion(
    *, content: str | None = "hello", reason: str = "stop", arguments: str | None = None
) -> ChatCompletion:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if arguments is not None:
        message["tool_calls"] = [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "inspect", "arguments": arguments},
            }
        ]
    return ChatCompletion.model_validate(
        {
            "id": "response_1",
            "object": "chat.completion",
            "created": 0,
            "model": "fake-model",
            "choices": [{"index": 0, "message": message, "finish_reason": reason}],
            "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5},
        }
    )


def fake_client(*responses: Any) -> tuple[openai.OpenAI, Mock]:
    create = Mock(side_effect=list(responses))
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    return cast(openai.OpenAI, client), create


def test_plain_text_and_protocol() -> None:
    fake, create = fake_client(completion())
    client = OpenAICompatClient(ModelConfig(), client=fake)
    assert isinstance(client, ModelClient)
    with patch("base_harness.model.openai_compat.time.monotonic", side_effect=[10.0, 10.5]):
        response = client.complete([Message("user", "hi")], [])
    assert response.message == Message("assistant", "hello")
    assert response.finish_reason is FinishReason.STOP
    assert response.model == "fake-model"
    assert response.usage == {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}
    assert response.latency_s == 0.5
    assert "tools" not in create.call_args.kwargs


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(' {"url": "https://example.test"} ', {"url": "https://example.test"}), ("{}", {})],
)
def test_valid_tool_arguments(raw: str, expected: dict[str, Any]) -> None:
    fake, _ = fake_client(completion(content=None, arguments=raw))
    response = OpenAICompatClient(ModelConfig(), client=fake).complete([], [])
    call = response.message.tool_calls[0]
    assert call == ToolCall("call_1", "inspect", expected, raw)
    assert response.message.content == ""
    assert response.finish_reason is FinishReason.TOOL_CALLS


@pytest.mark.parametrize("raw", ['{"url":', "[]", '"text"', "null", "1"])
def test_invalid_arguments_preserve_raw(raw: str) -> None:
    fake, _ = fake_client(completion(arguments=raw))
    call = OpenAICompatClient(ModelConfig(), client=fake).complete([], []).message.tool_calls[0]
    assert call.arguments is None
    assert call.parse_error
    assert call.raw_arguments == raw


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("stop", FinishReason.STOP),
        ("tool_calls", FinishReason.TOOL_CALLS),
        ("length", FinishReason.LENGTH),
        ("content_filter", FinishReason.OTHER),
        ("future_reason", FinishReason.OTHER),
    ],
)
def test_finish_reason(reason: str, expected: FinishReason) -> None:
    response = completion()
    response.choices[0].finish_reason = cast(Any, reason)
    fake, _ = fake_client(response)
    assert OpenAICompatClient(ModelConfig(), client=fake).complete([], []).finish_reason is expected


def test_length_with_tool_calls_stays_length() -> None:
    fake, _ = fake_client(completion(reason="length", arguments="{"))
    result = OpenAICompatClient(ModelConfig(), client=fake).complete([], [])
    assert result.finish_reason is FinishReason.LENGTH
    assert result.message.tool_calls[0].parse_error


def test_payload_and_tool_message_round_trip() -> None:
    fake, create = fake_client(completion(arguments=' {"x": 1} '), completion())
    config = ModelConfig(model="configured", temperature=0.3, max_tokens=123, reasoning_effort="")
    client = OpenAICompatClient(config, client=fake)
    first = client.complete([], [])
    calls = first.message.tool_calls + (ToolCall("call_2", "fallback", {"y": 2}),)
    tools = [{"type": "function", "function": {"name": "inspect"}}]
    client.complete(
        [
            Message("system", "instructions"),
            Message("assistant", tool_calls=calls),
            Message("tool", "result", tool_call_id="call_1", name="inspect"),
        ],
        tools,
    )
    payload = create.call_args.kwargs
    assert payload["model"] == "configured"
    assert payload["temperature"] == 0.3
    assert payload["max_tokens"] == 123
    assert payload["tools"] == tools
    assert "reasoning_effort" not in payload
    assert payload["messages"][0] == {"role": "system", "content": "instructions"}
    wire_calls = payload["messages"][1]["tool_calls"]
    assert wire_calls[0] == {
        "id": "call_1",
        "type": "function",
        "function": {"name": "inspect", "arguments": ' {"x": 1} '},
    }
    assert json.loads(wire_calls[1]["function"]["arguments"]) == {"y": 2}
    assert payload["messages"][2] == {
        "role": "tool",
        "content": "result",
        "tool_call_id": "call_1",
        "name": "inspect",
    }


def test_reasoning_effort_and_empty_argument_fallback() -> None:
    fake, create = fake_client(completion())
    OpenAICompatClient(ModelConfig(reasoning_effort="high"), client=fake).complete(
        [Message("assistant", tool_calls=(ToolCall("id", "tool", None),))], []
    )
    payload = create.call_args.kwargs
    assert payload["reasoning_effort"] == "high"
    assert payload["messages"][0]["tool_calls"][0]["function"]["arguments"] == "{}"


@pytest.mark.parametrize("field", ["reasoning_content", "reasoning"])
@pytest.mark.parametrize("attribute", [True, False])
def test_reasoning_and_missing_ids_and_usage(field: str, attribute: bool) -> None:
    message = SimpleNamespace(
        content=None,
        tool_calls=[SimpleNamespace(function=SimpleNamespace(name="inspect", arguments="{}"))],
        model_extra={} if attribute else {field: "thinking"},
    )
    if attribute:
        setattr(message, field, "thinking")
    response = SimpleNamespace(
        choices=[SimpleNamespace(message=message, finish_reason="stop")], model="fake", usage=None
    )
    fake, _ = fake_client(response, response)
    client = OpenAICompatClient(ModelConfig(), client=fake)
    first, second = client.complete([], []), client.complete([], [])
    assert first.reasoning == "thinking"
    assert first.usage == {}
    assert first.message.tool_calls[0].id
    assert first.message.tool_calls[0].id != second.message.tool_calls[0].id


def test_duplicate_provider_tool_call_ids_are_made_unique_across_turns() -> None:
    response = completion(content=None, arguments="{}")
    fake, _ = fake_client(response, response)
    client = OpenAICompatClient(ModelConfig(), client=fake)
    first = client.complete([], []).message.tool_calls[0]
    second = client.complete([], []).message.tool_calls[0]
    assert first.id == "call_1"
    assert second.id.startswith("call_")
    assert second.id != first.id


def test_reasoning_alias_in_model_extra() -> None:
    message = SimpleNamespace(
        content="done", tool_calls=[], model_extra={"reasoning": "server trace"}
    )
    response = SimpleNamespace(
        choices=[SimpleNamespace(message=message, finish_reason="stop")],
        model="fake",
        usage=None,
    )
    fake, _ = fake_client(response)
    result = OpenAICompatClient(ModelConfig(), client=fake).complete([], [])
    assert result.reasoning == "server trace"


def transient_error(kind: str) -> openai.APIError:
    request = httpx.Request("POST", "https://example.test")
    if kind == "connection":
        return openai.APIConnectionError(request=request)
    if kind == "timeout":
        return openai.APITimeoutError(request=request)
    status = 429 if kind == "rate" else 500
    cls = openai.RateLimitError if kind == "rate" else openai.InternalServerError
    return cls("temporary", response=httpx.Response(status, request=request), body=None)


@pytest.mark.parametrize("kind", ["connection", "timeout", "rate", "internal"])
def test_retry_then_success(kind: str) -> None:
    fake, create = fake_client(transient_error(kind), transient_error(kind), completion())
    sleep = Mock()
    client = OpenAICompatClient(ModelConfig(max_retries=2), client=fake, sleep=sleep)
    assert client.complete([], []).message.content == "hello"
    assert create.call_count == 3
    assert [call.args[0] for call in sleep.call_args_list] == [1.0, 2.0]


@pytest.mark.parametrize("retries", [0, 2])
def test_retry_exhaustion(retries: int) -> None:
    error = transient_error("connection")
    fake, create = fake_client(*([error] * (retries + 1)))
    sleep = Mock()
    client = OpenAICompatClient(ModelConfig(max_retries=retries), client=fake, sleep=sleep)
    with pytest.raises(ModelError) as caught:
        client.complete([], [])
    assert caught.value.retryable
    assert caught.value.__cause__ is error
    assert create.call_count == retries + 1
    assert sleep.call_count == retries


def test_non_retryable_error() -> None:
    error = openai.BadRequestError(
        "bad request",
        response=httpx.Response(400, request=httpx.Request("POST", "https://example.test")),
        body=None,
    )
    fake, create = fake_client(error)
    sleep = Mock()
    client = OpenAICompatClient(ModelConfig(), client=fake, sleep=sleep)
    with pytest.raises(ModelError) as caught:
        client.complete([], [])
    assert not caught.value.retryable
    assert caught.value.__cause__ is error
    assert create.call_count == 1
    sleep.assert_not_called()


def test_empty_choices() -> None:
    fake, _ = fake_client(SimpleNamespace(choices=[]))
    with pytest.raises(ModelError, match="no choices"):
        OpenAICompatClient(ModelConfig(), client=fake).complete([], [])


def test_constructs_sdk_with_explicit_config() -> None:
    config = ModelConfig(
        base_url="https://example.test/v1", api_key=secrets.token_urlsafe(), timeout_s=12
    )
    with patch("base_harness.model.openai_compat.openai.OpenAI") as constructor:
        OpenAICompatClient(config)
    constructor.assert_called_once_with(
        base_url=config.base_url, api_key=config.api_key, timeout=12, max_retries=0
    )


def test_scripted_order_recording_and_exhaustion() -> None:
    first = ModelResponse(Message("assistant", "one"), FinishReason.STOP)
    second = ModelResponse(Message("assistant", "two"), FinishReason.STOP)
    error = ValueError("scripted failure")
    client = ScriptedClient([first, error, second])
    assert isinstance(client, ModelClient)
    messages = [Message("user", "hi")]
    tools = [{"type": "function"}]
    assert client.complete(messages, tools) is first
    messages.clear()
    tools.clear()
    assert client.calls[0] == ([Message("user", "hi")], [{"type": "function"}])
    with pytest.raises(ValueError) as caught:
        client.complete([], [])
    assert caught.value is error
    assert client.complete([], []) is second
    with pytest.raises(ModelError, match="exhausted"):
        client.complete([], [])
    assert len(client.calls) == 4


def test_response_format_scoped_to_tool_free_calls_and_validated() -> None:
    fake, create = fake_client(completion(content='{"ok": true}'), completion())
    client = OpenAICompatClient(
        ModelConfig(), client=fake, response_format={"type": "json_object"}
    )
    client.complete([Message("user", "plan")], [])
    assert create.call_args_list[0].kwargs["response_format"] == {"type": "json_object"}

    tools = [{"type": "function", "function": {"name": "inspect"}}]
    client.complete([Message("user", "work")], tools)
    assert "response_format" not in create.call_args_list[1].kwargs
    assert create.call_args_list[1].kwargs["tools"] == tools

    with pytest.raises(ValueError, match="response_format"):
        OpenAICompatClient(ModelConfig(), client=fake, response_format={})
    with pytest.raises(ValueError, match="response_format"):
        OpenAICompatClient(ModelConfig(), client=fake, response_format=cast(Any, "json_object"))
