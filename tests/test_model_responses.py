"""Deterministic Responses coverage; all SDK calls use fakes or MockTransport."""

from __future__ import annotations

import copy
import json
from traceback import format_exception
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

import httpx
import openai
import pytest
from openai.types.responses import Response

from base_harness.config import ModelConfig
from base_harness.errors import ModelContextLimitError, ModelError
from base_harness.model import OpenAICompatClient
from base_harness.model.exchanges import ExchangeCapture, _AuditedModel
from base_harness.protocols import ModelClient
from base_harness.types import FinishReason, Message, ToolCall

TOOL = {
    "type": "function",
    "function": {
        "name": "inspect",
        "description": "Inspect a URL",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}},
    },
}


def response(*output: dict[str, Any], **extra: Any) -> Response:
    return Response.model_validate(
        {
            "id": "resp_test",
            "object": "response",
            "created_at": 0,
            "model": "gpt-6-luna",
            "status": "completed",
            "parallel_tool_calls": True,
            "tool_choice": "auto",
            "tools": [],
            "output": list(output),
            "usage": {
                "input_tokens": 2,
                "output_tokens": 3,
                "total_tokens": 5,
                "input_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 0},
                "output_tokens_details": {"reasoning_tokens": 1},
            },
            **extra,
        }
    )


def text(value: str = "hello") -> dict[str, Any]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "output_text", "text": value, "annotations": []}],
    }


def function(arguments: str = '{"url": "https://example.test"}') -> dict[str, Any]:
    return {
        "id": "fc_item_id",
        "type": "function_call",
        "call_id": "call_test",
        "name": "inspect",
        "arguments": arguments,
        "status": "completed",
    }


def fake_client(*results: Any) -> tuple[openai.OpenAI, Mock]:
    create = Mock(side_effect=results)
    return cast(openai.OpenAI, SimpleNamespace(responses=SimpleNamespace(create=create))), create


def test_responses_usage_states_cache_counts_only_when_above_zero() -> None:
    """Cache reads/writes are parts of input_tokens. An uncached call keeps its three keys
    (the default `response()` reports zero for both; see the usage assertion below)."""
    cached = response(text("one"))
    cached.usage.input_tokens = 900
    cached.usage.total_tokens = 903
    cached.usage.input_tokens_details.cached_tokens = 640
    cached.usage.input_tokens_details.cache_write_tokens = 128
    fake, _create = fake_client(cached)
    result = OpenAICompatClient(ModelConfig(), client=fake).complete([Message("user", "hi")], [])
    assert result.usage == {
        "prompt_tokens": 900, "completion_tokens": 3, "total_tokens": 903,
        "cached_tokens": 640, "cache_creation_tokens": 128,
    }


def json_size(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


def test_default_responses_text_protocol_usage_and_latency() -> None:
    fake, create = fake_client(response(text("one"), text("two")))
    client = OpenAICompatClient(ModelConfig(max_output_tokens=123), client=fake)
    assert isinstance(client, ModelClient)
    with patch("base_harness.model.openai_compat.time.monotonic", side_effect=[1.0, 1.5]):
        result = client.complete([Message("system", "rules"), Message("user", "hi")], [])
    assert result.message == Message("assistant", "onetwo")
    assert result.finish_reason is FinishReason.STOP
    assert result.model == "gpt-6-luna"
    assert result.latency_s == 0.5
    assert result.usage == {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}
    payload = create.call_args.kwargs
    assert payload["input"] == [
        {"type": "message", "role": "system", "content": "rules"},
        {"type": "message", "role": "user", "content": "hi"},
    ]
    assert payload["max_output_tokens"] == 123
    assert not {"messages", "max_tokens", "reasoning_effort", "response_format"} & payload.keys()


def test_medium_reasoning_function_and_tool_result_round_trip() -> None:
    reasoning = {
        "id": "rs_test",
        "type": "reasoning",
        "encrypted_content": "opaque-test-content",
        "summary": [{"type": "summary_text", "text": "summary"}],
    }
    fake, create = fake_client(response(reasoning, function()), response(text("done")))
    client = OpenAICompatClient(
        ModelConfig(model="gpt-6-luna", reasoning_effort="medium", max_output_tokens=8192),
        client=fake,
    )
    original = copy.deepcopy(TOOL)
    first = client.complete([Message("user", "inspect")], [TOOL])
    assert first.finish_reason is FinishReason.TOOL_CALLS
    call = first.message.tool_calls[0]
    assert call == ToolCall(
        "call_test", "inspect", {"url": "https://example.test"}, '{"url": "https://example.test"}'
    )
    assert call.id != "fc_item_id"
    assert first.reasoning == "summary"
    user = Message("user", "검사")
    history = [user, first.message, Message("tool", "결과", tool_call_id=call.id, name=call.name)]
    estimate = client.estimate_payload_bytes(history, [TOOL])
    without_call = client.estimate_payload_bytes([user], [TOOL])
    assert create.call_count == 1
    assert client.complete(history, [TOOL]).message.content == "done"
    for sent in create.call_args_list:
        payload = sent.kwargs
        assert payload["reasoning"] == {"effort": "medium"}
        assert payload["max_output_tokens"] == 8192
        assert payload["store"] is False
        assert payload["include"] == ["reasoning.encrypted_content"]
        assert not {"temperature", "top_p", "logprobs", "max_tokens"} & payload.keys()
        assert payload["tools"] == [{"type": "function", "strict": False, **TOOL["function"]}]
    replay_payload = create.call_args.kwargs
    assert replay_payload["input"] == [
        {"type": "message", "role": "user", "content": "검사"},
        {**reasoning, "summary": []},
        {
            "type": "function_call",
            "call_id": "call_test",
            "name": "inspect",
            "arguments": call.raw_arguments,
        },
        {"type": "function_call_output", "call_id": "call_test", "output": "결과"},
    ]
    assert estimate == json_size(replay_payload)
    assert without_call == json_size({**replay_payload, "input": replay_payload["input"][:1]})
    assert original == TOOL


@pytest.mark.parametrize("effort", ["none", "", "medium", "high"])
def test_reasoning_and_sampling_fields(effort: str) -> None:
    fake, create = fake_client(response(text()))
    OpenAICompatClient(ModelConfig(reasoning_effort=effort, temperature=0.7), client=fake).complete(
        [], []
    )
    payload = create.call_args.kwargs
    assert payload.get("reasoning") == ({"effort": effort} if effort else None)
    assert ("temperature" in payload) == (effort == "none")
    assert not {"top_p", "logprobs", "top_logprobs"} & payload.keys()


@pytest.mark.parametrize("raw", ["{", "[]", "null", '"text"'])
def test_invalid_arguments_preserve_tool_error_contract(raw: str) -> None:
    fake, _ = fake_client(response(function(raw)))
    call = OpenAICompatClient(ModelConfig(), client=fake).complete([], []).message.tool_calls[0]
    assert call.raw_arguments == raw
    assert call.arguments is None
    assert call.parse_error


@pytest.mark.parametrize(
    ("status", "detail", "expected"),
    [
        ("completed", None, FinishReason.TOOL_CALLS),
        ("incomplete", "max_output_tokens", FinishReason.LENGTH),
        ("incomplete", "content_filter", FinishReason.REFUSAL),
        ("incomplete", "max_messages", FinishReason.OTHER),
    ],
)
def test_status_normalization_with_calls(status, detail, expected) -> None:
    fake, _ = fake_client(
        response(
            function(), status=status, incomplete_details={"reason": detail} if detail else None
        )
    )
    result = OpenAICompatClient(ModelConfig(), client=fake).complete([], [])
    assert result.finish_reason is expected


def test_empty_truncated_output_and_refusal() -> None:
    refused = text()
    refused["content"] = [{"type": "refusal", "refusal": "cannot comply"}]
    fake, _ = fake_client(
        response(status="incomplete", incomplete_details={"reason": "max_output_tokens"}),
        response(refused),
    )
    client = OpenAICompatClient(ModelConfig(), client=fake)
    assert client.complete([], []).finish_reason is FinishReason.LENGTH
    result = client.complete([], [])
    assert result.message.content == "cannot comply"
    assert result.finish_reason is FinishReason.REFUSAL


@pytest.mark.parametrize(
    "malformed",
    [
        SimpleNamespace(status="completed"),
        SimpleNamespace(status="completed", output=[]),
        SimpleNamespace(status="cancelled"),
        SimpleNamespace(status="in_progress"),
        SimpleNamespace(status="completed", output=[SimpleNamespace(type="function_call")]),
        SimpleNamespace(status="completed", output=[SimpleNamespace(type="message", content=None)]),
        SimpleNamespace(status="completed", output=[SimpleNamespace(type="unexpected")]),
    ],
)
def test_malformed_responses_raise_model_error(malformed) -> None:
    fake, create = fake_client(malformed)
    with pytest.raises(ModelError) as caught:
        OpenAICompatClient(ModelConfig(), client=fake).complete([], [])
    assert not caught.value.retryable
    assert create.call_count == 1


@pytest.mark.parametrize(
    ("code", "error_type", "retryable"),
    [
        ("server_error", ModelError, True),
        ("rate_limit_exceeded", ModelError, True),
        ("invalid_prompt", ModelError, False),
        ("max_tokens_exceeded", ModelError, False),
        ("string_above_max_length", ModelError, False),
        ("unknown", ModelError, False),
        ("context_length_exceeded", ModelContextLimitError, False),
        (" PROMPT_TOO_LONG ", ModelContextLimitError, False),
        ("input_too_long", ModelContextLimitError, False),
    ],
)
def test_failed_response_retry_and_exhaustion(
    code: str, error_type: type[ModelError], retryable: bool
) -> None:
    failed = SimpleNamespace(status="failed", error=SimpleNamespace(code=code))
    fake, create = fake_client(failed, failed)
    sleep = Mock()
    with pytest.raises(ModelError) as caught:
        OpenAICompatClient(ModelConfig(max_retries=1), client=fake, sleep=sleep).complete([], [])
    assert type(caught.value) is error_type
    if isinstance(caught.value, ModelContextLimitError):
        assert caught.value.provider_code == code.strip().lower()
        assert caught.value.pre_send is False
    assert caught.value.retryable is retryable
    assert create.call_count == (2 if retryable else 1)
    assert sleep.call_count == int(retryable)


@pytest.mark.parametrize(
    ("error_class", "body", "detail", "expected_code"),
    [
        (
            openai.BadRequestError,
            {"code": "context_length_exceeded"},
            "rejected",
            "context_length_exceeded",
        ),
        (
            openai.BadRequestError,
            {"error": {"code": " PROMPT_TOO_LONG "}},
            "rejected",
            "prompt_too_long",
        ),
        (openai.APIStatusError, {"code": "input_too_long"}, "rejected", "input_too_long"),
        (openai.BadRequestError, None, "CONTEXT_LENGTH_EXCEEDED", None),
        (openai.BadRequestError, None, "Your input exceeds the context window", None),
        (openai.BadRequestError, None, "The prompt is too long", None),
        (openai.BadRequestError, None, "The input is too long", None),
        (openai.BadRequestError, None, "Context length exceeded", None),
        (
            openai.APIStatusError,
            {"code": "invalid_request_error"},
            "This model's maximum context length is 1024",
            "invalid_request_error",
        ),
    ],
)
def test_sdk_context_limit_errors_are_redacted_and_never_retried(
    error_class, body, detail, expected_code
) -> None:
    key = "sk-context-test-secret"
    request = httpx.Request("POST", "https://provider.example.invalid/v1/responses")
    error = error_class(
        f"{detail} (key {key})", response=httpx.Response(400, request=request), body=body
    )
    fake, create = fake_client(error)
    sleep = Mock()
    client = OpenAICompatClient(ModelConfig(api_key=key, max_retries=2), client=fake, sleep=sleep)
    with pytest.raises(ModelContextLimitError) as caught:
        client.complete([], [])
    assert str(caught.value) == f"{detail} (key [redacted])"
    assert key not in "".join(format_exception(caught.value))
    assert caught.value.code == "context_length_exceeded"
    assert caught.value.provider_code == expected_code
    assert caught.value.retryable is False
    assert caught.value.pre_send is False
    assert create.call_count == 1
    sleep.assert_not_called()


@pytest.mark.parametrize(
    ("status", "code", "detail"),
    [
        (400, None, "Missing required schema field"),
        (400, "invalid_request_error", "Unsupported parameter"),
        (400, "max_tokens_exceeded", "Maximum context length setting is invalid"),
        (400, "string_above_max_length", "Input is too long"),
        (401, "context_length_exceeded", "Context length exceeded"),
        (403, "context_length_exceeded", "Context length exceeded"),
        (404, "context_length_exceeded", "Context length exceeded"),
        (429, "context_length_exceeded", "Context length exceeded"),
        (500, "context_length_exceeded", "Context length exceeded"),
    ],
)
def test_other_sdk_status_errors_do_not_trigger_context_limit(status, code, detail) -> None:
    request = httpx.Request("POST", "https://provider.example.invalid/v1/responses")
    error = openai.APIStatusError(
        detail, response=httpx.Response(status, request=request), body={"code": code}
    )
    fake, create = fake_client(error)
    sleep = Mock()
    with pytest.raises(ModelError) as caught:
        OpenAICompatClient(ModelConfig(max_retries=2), client=fake, sleep=sleep).complete([], [])
    assert type(caught.value) is ModelError
    assert caught.value.retryable is False
    assert create.call_count == 1
    sleep.assert_not_called()


@pytest.mark.parametrize("kind", ["connection", "timeout", "rate", "internal", "bad_request"])
def test_sdk_api_error_mapping(kind: str) -> None:
    request = httpx.Request("POST", "https://provider.example.invalid/v1/responses")
    if kind == "connection":
        error = openai.APIConnectionError(request=request)
    elif kind == "timeout":
        error = openai.APITimeoutError(request=request)
    else:
        cls, status = {
            "rate": (openai.RateLimitError, 429),
            "internal": (openai.InternalServerError, 500),
            "bad_request": (openai.BadRequestError, 400),
        }[kind]
        error = cls(
            "maximum context length",
            response=httpx.Response(status, request=request),
            body={"code": "invalid_schema" if kind == "bad_request" else "context_length_exceeded"},
        )
    fake, create = fake_client(error, response(text()))
    sleep = Mock()
    client = OpenAICompatClient(ModelConfig(max_retries=1), client=fake, sleep=sleep)
    if kind == "bad_request":
        with pytest.raises(ModelError) as caught:
            client.complete([], [])
        assert type(caught.value) is ModelError
        assert not caught.value.retryable
        assert caught.value.__cause__ is error
        assert create.call_count == 1
    else:
        assert client.complete([], []).message.content == "hello"
        assert create.call_count == 2
        sleep.assert_called_once_with(1.0)


def test_duplicate_ids_and_fallback_arguments_in_history() -> None:
    fake, create = fake_client(response(function()), response(function()), response(text()))
    client = OpenAICompatClient(ModelConfig(), client=fake)
    first = client.complete([], []).message
    second = client.complete([], []).message
    assert first.tool_calls[0].id != second.tool_calls[0].id
    fallback = ToolCall("fallback", "inspect", {"a": 1})
    client.complete([first, second, Message("assistant", "note", (fallback,))], [])
    items = create.call_args.kwargs["input"]
    assert items[1]["call_id"] == second.tool_calls[0].id
    assert items[-2] == {"type": "message", "role": "assistant", "content": "note"}
    assert json.loads(items[-1]["arguments"]) == {"a": 1}


def test_reasoning_replay_is_isolated_when_provider_reuses_call_ids() -> None:
    def reason(value: str) -> dict[str, Any]:
        return {
            "type": "reasoning",
            "id": f"rs_{value}",
            "summary": [],
            "content": [{"type": "reasoning_text", "text": value}],
            "encrypted_content": f"encrypted_{value}",
        }

    fake, create = fake_client(
        response(reason("first"), function()),
        response(reason("second"), function()),
        response(text()),
        response(text()),
    )
    client = OpenAICompatClient(ModelConfig(reasoning_effort="medium"), client=fake)
    first = client.complete([], [])
    second = client.complete([], [])
    assert first.reasoning == "first"
    assert second.reasoning == "second"
    for result in (first, second):
        call = result.message.tool_calls[0]
        client.complete([result.message, Message("tool", "result", tool_call_id=call.id)], [TOOL])
        items = create.call_args.kwargs["input"]
        assert items[0]["encrypted_content"] == f"encrypted_{result.reasoning}"
        assert items[1]["call_id"] == call.id
        assert items[2]["call_id"] == call.id


def test_text_format_is_translated_and_scoped_to_tool_free_requests() -> None:
    fmt = {
        "type": "json_schema",
        "json_schema": {
            "name": "plan",
            "schema": {"type": "object", "description": "계획"},
            "strict": True,
        },
    }
    fake, create = fake_client(response(text()), response(text()))
    client = OpenAICompatClient(ModelConfig(), client=fake, response_format=fmt)
    messages = [Message("system", "규칙"), Message("user", "계획")]
    estimate = client.estimate_payload_bytes(messages, [])
    create.assert_not_called()
    client.complete(messages, [])
    assert create.call_args.kwargs["text"] == {
        "format": {"type": "json_schema", **fmt["json_schema"]}
    }
    assert estimate == json_size(create.call_args.kwargs)
    client.complete([], [TOOL])
    assert "text" not in create.call_args.kwargs


def test_model_payload_estimate_is_forwarded_when_capture_is_enabled(tmp_path) -> None:
    config = ModelConfig()
    client = OpenAICompatClient(config, capture_transport=True)
    try:
        capture = ExchangeCapture(tmp_path)
        audited = ExchangeCapture.bind(client, capture)
        unaudited = ExchangeCapture.bind(client, None)
        assert isinstance(audited, _AuditedModel)
        assert unaudited is client
        assert audited.model_config is client.model_config is config
        messages = [Message("user", "검사")]
        tools = [TOOL]
        with patch.object(client, "estimate_payload_bytes", return_value=123) as estimate:
            assert audited.estimate_payload_bytes(messages, tools) == 123
            estimate.assert_called_once_with(messages, tools)
        assert list(tmp_path.iterdir()) == []
        unsupported = _AuditedModel(object(), capture)
        assert unsupported.model_config is None
        assert unsupported.estimate_payload_bytes(messages, tools) is None
    finally:
        client._client.close()


def test_json_object_format_and_invalid_format() -> None:
    fake, create = fake_client(response(text()))
    client = OpenAICompatClient(ModelConfig(), client=fake, response_format={"type": "json_object"})
    client.complete([], [])
    assert create.call_args.kwargs["text"] == {"format": {"type": "json_object"}}
    for invalid in ({}, "json_object"):
        with pytest.raises(ValueError, match="response_format"):
            OpenAICompatClient(ModelConfig(), client=fake, response_format=cast(Any, invalid))


def test_harness_scopes_json_mode_to_official_openai_planner(tmp_path) -> None:
    from base_harness.app import Harness
    from base_harness.config import HarnessConfig
    from base_harness.types import ObjectiveSpec

    config = HarnessConfig(
        model=ModelConfig(base_url="https://api.openai.com/v1", api_key="test"),
        log_dir=tmp_path,
    )
    harness = Harness(config, tools=[])
    planner = harness._planner_model
    worker = harness._model
    assert planner is not worker
    assert planner.can_capture_exchanges and worker.can_capture_exchanges
    planner_payload = planner._responses.payload([Message("user", "Return JSON")], [])
    worker_payload = worker._responses.payload([Message("user", "Reply")], [])
    assert planner_payload["text"] == {"format": {"type": "json_object"}}
    assert "text" not in worker_payload
    assert "max_output_tokens" not in planner_payload
    assert "max_output_tokens" not in worker_payload
    assert "text" not in planner._responses.payload([Message("user", "Use tools")], [TOOL])
    manager = harness.create_manager(out_dir=tmp_path)
    try:
        engine = manager._factory(ObjectiveSpec("local JSON routing check"), tmp_path / "run")
        assert engine._planner._model._model is planner
        assert engine._worker._model._model is worker
    finally:
        manager.shutdown()


def test_harness_keeps_compatible_provider_and_injected_model_unformatted() -> None:
    from base_harness.app import Harness
    from base_harness.config import HarnessConfig
    from base_harness.model import ScriptedClient

    config = HarnessConfig(model=ModelConfig(base_url="http://localhost:1234/v1"))
    local = Harness(config, tools=[])
    assert local._planner_model is local._model
    assert "text" not in local._planner_model._responses.payload([], [])
    injected = ScriptedClient([])
    custom = Harness(config, model=injected, tools=[])
    assert custom._planner_model is custom._model is injected


@pytest.mark.parametrize("retries", [0, 2])
def test_sdk_retry_exhaustion(retries: int) -> None:
    error = openai.APIConnectionError(request=httpx.Request("POST", "https://example.invalid"))
    fake, create = fake_client(*([error] * (retries + 1)))
    sleep = Mock()
    client = OpenAICompatClient(ModelConfig(max_retries=retries), client=fake, sleep=sleep)
    with pytest.raises(ModelError) as caught:
        client.complete([], [])
    assert caught.value.retryable
    assert caught.value.__cause__ is error
    assert create.call_count == retries + 1
    assert sleep.call_count == retries


@pytest.mark.parametrize(
    ("limit", "expected"),
    [(None, {}), (0, {}), (123, {"max_output_tokens": 123})],
)
def test_sdk_routes_to_responses_endpoint_without_network(
    limit: int | None, expected: dict[str, int]
) -> None:
    seen: list[httpx.Request] = []

    def transport(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=response(text()).model_dump(mode="json"))

    with (
        httpx.Client(transport=httpx.MockTransport(transport)) as http_client,
        openai.OpenAI(
            api_key="test-only",
            base_url="https://provider.example.invalid/v1",
            http_client=http_client,
            max_retries=0,
        ) as sdk,
    ):
        config = ModelConfig(max_output_tokens=limit)
        assert OpenAICompatClient(config, client=sdk).complete([], []).message.content
    assert seen[0].url.path == "/v1/responses"
    payload = json.loads(seen[0].content)
    limit_keys = ("max_output_tokens", "max_tokens", "max_completion_tokens")
    assert {key: payload[key] for key in limit_keys if key in payload} == expected


def _cache_client(
    config: ModelConfig | None = None, **kwargs: Any
) -> tuple[OpenAICompatClient, Mock]:
    fake, create = fake_client(*(response(text()) for _ in range(4)))
    return OpenAICompatClient(config or ModelConfig(), client=fake, **kwargs), create


def test_default_options_keep_historical_request_bytes() -> None:
    client, create = _cache_client(
        ModelConfig(model="m", reasoning_effort="none", temperature=0.0),
        response_format={"type": "json_object"},
    )
    messages = [Message("system", "규칙"), Message("user", "hi")]
    client.complete(messages, [TOOL])
    client.complete(messages, [TOOL], tool_choice=None, prompt_cache_key=None)
    client.complete(messages, [])
    with_tools, explicit_none, tool_free = (call.kwargs for call in create.call_args_list)
    tool_wire = {"type": "function", "strict": False, **TOOL["function"]}
    expected = (
        '{"model": "m", "input": [{"type": "message", "role": "system", "content": "규칙"}, '
        '{"type": "message", "role": "user", "content": "hi"}], "store": false, '
        '"reasoning": {"effort": "none"}, "temperature": 0.0, '
        f'"tools": [{json.dumps(tool_wire, ensure_ascii=False)}]}}'
    )
    assert json.dumps(with_tools, ensure_ascii=False) == expected
    assert json.dumps(explicit_none, ensure_ascii=False) == expected
    assert tool_free["text"] == {"format": {"type": "json_object"}}
    for payload in (with_tools, explicit_none, tool_free):
        assert not {"tool_choice", "prompt_cache_key"} & payload.keys()


def test_tool_choice_none_keeps_tools_prefix_when_supported() -> None:
    config = ModelConfig(supports_tool_choice_none=True)
    client, create = _cache_client(config, response_format={"type": "json_object"})
    messages = [Message("system", "규칙"), Message("user", "결정")]
    estimate = client.estimate_payload_bytes(messages, [TOOL], tool_choice="none")
    client.complete(messages, [TOOL])
    client.complete(messages, [TOOL], tool_choice="none")
    acting, deciding = (call.kwargs for call in create.call_args_list)
    assert deciding["tools"] == acting["tools"] == [
        {"type": "function", "strict": False, **TOOL["function"]}
    ]
    assert deciding["tool_choice"] == "none"
    assert deciding["text"] == {"format": {"type": "json_object"}}
    assert {k: v for k, v in deciding.items() if k not in {"tool_choice", "text"}} == acting
    prefix = json.dumps(acting, ensure_ascii=False)
    assert json.dumps(deciding, ensure_ascii=False).startswith(prefix[: prefix.index('"tools"')])
    assert estimate == json_size(deciding)
    assert "tool_choice" not in client._responses.payload(messages, [], tool_choice="none")


def test_tool_choice_none_falls_back_to_tool_free_request_by_default() -> None:
    client, create = _cache_client(response_format={"type": "json_object"})
    messages = [Message("user", "결정")]
    estimate = client.estimate_payload_bytes(messages, [TOOL], tool_choice="none")
    client.complete(messages, [TOOL], tool_choice="none")
    payload = create.call_args.kwargs
    assert not {"tools", "tool_choice"} & payload.keys()
    assert payload == client._responses.payload(messages, [])
    assert estimate == json_size(payload)


@pytest.mark.parametrize("choice", ["auto", "required"])
def test_other_string_tool_choices_are_forwarded_with_tools(choice: str) -> None:
    client, create = _cache_client()
    client.complete([], [TOOL], tool_choice=choice)
    assert create.call_args.kwargs["tool_choice"] == choice
    assert create.call_args.kwargs["tools"]
    assert "tool_choice" not in client._responses.payload([], [], tool_choice=choice)


@pytest.mark.parametrize("choice", ["", "None", "function", "inspect"])
def test_invalid_tool_choice_is_rejected_before_send(choice: str) -> None:
    client, create = _cache_client(ModelConfig(supports_tool_choice_none=True))
    with pytest.raises(ModelError, match="tool_choice"):
        client.complete([], [TOOL], tool_choice=choice)
    create.assert_not_called()


def test_prompt_cache_key_from_config_and_per_call_override() -> None:
    client, create = _cache_client(ModelConfig(prompt_cache_key="planner:run-1"))
    messages = [Message("user", "hi")]
    estimate = client.estimate_payload_bytes(messages, [TOOL])
    client.complete(messages, [TOOL])
    configured = create.call_args.kwargs
    assert configured["prompt_cache_key"] == "planner:run-1"
    assert estimate == json_size(configured)
    override = client.estimate_payload_bytes(messages, [], prompt_cache_key="worker.7")
    client.complete(messages, [], prompt_cache_key="worker.7")
    assert create.call_args.kwargs["prompt_cache_key"] == "worker.7"
    assert override == json_size(create.call_args.kwargs)
    plain, plain_create = _cache_client()
    plain.complete(messages, [], prompt_cache_key="only-this-call")
    assert plain_create.call_args.kwargs["prompt_cache_key"] == "only-this-call"


@pytest.mark.parametrize("key", ["", " key", "a/b", "x" * 65, "키", "sk test"])
def test_invalid_prompt_cache_key_override_is_rejected_before_send(key: str) -> None:
    client, create = _cache_client()
    with pytest.raises(ModelError, match="prompt_cache_key"):
        client.complete([], [], prompt_cache_key=key)
    create.assert_not_called()


def test_prompt_cache_key_never_echoes_the_api_key() -> None:
    client, create = _cache_client(ModelConfig(api_key="sk-test-only-123"))
    with pytest.raises(ModelError, match="secret"):
        client.complete([], [], prompt_cache_key="sk-test-only-123")
    create.assert_not_called()


def test_tool_choice_and_cache_key_reach_responses_wire() -> None:
    seen: list[httpx.Request] = []

    def transport(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=response(text()).model_dump(mode="json"))

    with (
        httpx.Client(transport=httpx.MockTransport(transport)) as http_client,
        openai.OpenAI(
            api_key="test-only",
            base_url="https://provider.example.invalid/v1",
            http_client=http_client,
            max_retries=0,
        ) as sdk,
    ):
        config = ModelConfig(supports_tool_choice_none=True, prompt_cache_key="cfg-key")
        client = OpenAICompatClient(config, client=sdk)
        client.complete([Message("user", "hi")], [TOOL])
        client.complete([Message("user", "hi")], [TOOL], tool_choice="none", prompt_cache_key="k2")
    first, second = (json.loads(request.content) for request in seen)
    assert first["prompt_cache_key"] == "cfg-key" and "tool_choice" not in first
    assert second["prompt_cache_key"] == "k2"
    assert second["tool_choice"] == "none"
    assert second["tools"] == first["tools"]


def test_configurable_exponential_backoff_and_cap():
    req = httpx.Request("POST", "https://provider.example.invalid/v1/responses")
    err = openai.InternalServerError(
        "bad gateway", response=httpx.Response(502, request=req), body=None
    )
    fake, _ = fake_client(err, err, err, err, response(text("recovered")))
    sleep = Mock()
    client = OpenAICompatClient(
        ModelConfig(max_retries=4, retry_backoff_base_s=5.0, retry_backoff_max_s=25.0),
        client=fake,
        sleep=sleep,
    )
    out = client.complete([Message("user", "hi")], [])
    assert out.message.content == "recovered"
    assert [call.args[0] for call in sleep.call_args_list] == [5.0, 10.0, 20.0, 25.0]


def test_http_408_is_retried_and_respects_retry_after_capped():
    req = httpx.Request("POST", "https://provider.example.invalid/v1/responses")
    err_408 = openai.APIStatusError(
        "request timeout",
        response=httpx.Response(408, headers={"Retry-After": "12"}, request=req),
        body=None,
    )
    err_408_huge = openai.APIStatusError(
        "request timeout",
        response=httpx.Response(408, headers={"Retry-After": "999"}, request=req),
        body=None,
    )
    fake, _ = fake_client(err_408, err_408_huge, response(text("ok")))
    sleep = Mock()
    client = OpenAICompatClient(
        ModelConfig(max_retries=2, retry_backoff_base_s=5.0, retry_backoff_max_s=30.0),
        client=fake,
        sleep=sleep,
    )
    out = client.complete([Message("user", "hi")], [])
    assert out.message.content == "ok"
    assert [call.args[0] for call in sleep.call_args_list] == [12.0, 30.0]


def test_http_408_exhaustion_raises_retryable_model_error():
    req = httpx.Request("POST", "https://provider.example.invalid/v1/responses")
    err_408 = openai.APIStatusError(
        "request timeout", response=httpx.Response(408, request=req), body=None
    )
    fake, _ = fake_client(err_408, err_408)
    sleep = Mock()
    client = OpenAICompatClient(
        ModelConfig(max_retries=1, retry_backoff_base_s=3.0, retry_backoff_max_s=30.0),
        client=fake,
        sleep=sleep,
    )
    with pytest.raises(ModelError) as exc_info:
        client.complete([Message("user", "hi")], [])
    assert exc_info.value.retryable is True
    sleep.assert_called_once_with(3.0)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"retry_backoff_base_s": 0.0},
        {"retry_backoff_base_s": -1.0},
        {"retry_backoff_base_s": True},
        {"retry_backoff_max_s": 0.0},
        {"retry_backoff_base_s": 10.0, "retry_backoff_max_s": 5.0},
    ],
)
def test_invalid_retry_backoff_config_rejected(kwargs):
    from base_harness.errors import ConfigError

    with pytest.raises(ConfigError):
        ModelConfig(**kwargs)


def test_multi_turn_message_items_include_explicit_type_message() -> None:
    """Strict Responses servers (e.g. vLLM) require explicit type='message' on input items."""
    fake, create = fake_client(response(text("retry ok")))
    client = OpenAICompatClient(ModelConfig(), client=fake)
    history = [
        Message("system", "rules"),
        Message("user", "round 2"),
        Message("assistant", '{"invalid": true}'),
        Message("user", "fix your json"),
    ]
    result = client.complete(history, [])
    assert result.message.content == "retry ok"
    assert create.call_args.kwargs["input"] == [
        {"type": "message", "role": "system", "content": "rules"},
        {"type": "message", "role": "user", "content": "round 2"},
        {"type": "message", "role": "assistant", "content": '{"invalid": true}'},
        {"type": "message", "role": "user", "content": "fix your json"},
    ]


def test_replay_capability_follows_the_provider_flag_and_is_forwarded(tmp_path) -> None:
    from base_harness.protocols import model_replay_rounds, model_replays_transcript

    cases = (
        (ModelConfig(), False, None),
        (ModelConfig(cross_round_delta_rounds=6), False, None),
        (ModelConfig(cross_round_delta=True), True, 4),
        (ModelConfig(cross_round_delta=True, cross_round_delta_rounds=2), True, 2),
    )
    for config, replays, rounds in cases:
        client = OpenAICompatClient(config, capture_transport=True)
        try:
            assert (client.replays_transcript, client.replay_rounds) == (replays, rounds)
            audited = ExchangeCapture.bind(client, ExchangeCapture(tmp_path))
            assert isinstance(audited, _AuditedModel)
            for model in (client, audited):
                assert model_replays_transcript(model) is replays
                assert model_replay_rounds(model) == rounds
        finally:
            client._client.close()
    unsupported = _AuditedModel(object(), ExchangeCapture(tmp_path))
    assert not model_replays_transcript(unsupported) and model_replay_rounds(unsupported) is None
    for value in (True, 0, "4", 4.0):
        assert model_replay_rounds(SimpleNamespace(replay_rounds=value)) is None
    assert not model_replays_transcript(SimpleNamespace(replays_transcript="yes"))


def test_the_replay_flag_does_not_change_a_request_body() -> None:
    messages = [Message("system", "규칙"), Message("user", "hi"),
                Message("assistant", "ok"), Message("user", "update")]
    bodies = []
    for config in (ModelConfig(model="m"), ModelConfig(model="m", cross_round_delta=True)):
        client, create = _cache_client(config)
        client.complete(messages, [TOOL])
        bodies.append(json.dumps(create.call_args.kwargs, ensure_ascii=False))
    assert bodies[0] == bodies[1] and "prompt_cache_key" not in bodies[0]
