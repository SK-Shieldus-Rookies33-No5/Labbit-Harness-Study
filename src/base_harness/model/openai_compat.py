"""OpenAI 호환 API 요청과 응답을 하네스 계약으로 변환한다."""

from __future__ import annotations

import copy
import json
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from threading import Lock
from typing import Any
from uuid import uuid4

import openai

from base_harness.config import ModelConfig
from base_harness.errors import ModelError
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


class OpenAICompatClient:
    """설정된 재시도 한도 안에서 동기 모델 호출을 수행한다."""

    def __init__(
        self,
        config: ModelConfig,
        *,
        client: openai.OpenAI | None = None,
        sleep: Callable[[float], None] = time.sleep,
        response_format: Mapping[str, Any] | None = None,
    ) -> None:
        """Create a client; `client` injects a preconfigured SDK object (not closed here).

        `response_format` is an opt-in, per-client OpenAI `response_format` value such as
        `{"type": "json_object"}`. It is unset by default and is sent only on tool-free
        requests: a `complete()` call that passes `tools` never carries it, so a client
        configured this way cannot constrain tool-calling turns. It is a provider-side
        output hint only; callers must still validate the returned content themselves.
        """
        if response_format is not None and (
            not isinstance(response_format, Mapping) or not response_format
        ):
            raise ValueError("response_format must be a nonempty mapping")
        self._config = config
        self._response_format = copy.deepcopy(dict(response_format)) if response_format else None
        self._client = (
            client
            if client is not None
            else openai.OpenAI(
                base_url=config.base_url,
                api_key=config.api_key,
                timeout=config.timeout_s,
                max_retries=0,
            )
        )
        self._sleep = sleep
        # 일부 OpenAI 호환 서버가 매 응답에 call_1 같은 id를 재사용한다. 대화 전체에서
        # 유일한 id로 정규화해 후속 tool 메시지가 이전 호출과 충돌하지 않게 한다.
        self._tool_call_ids: set[str] = set()
        self._lock = Lock()

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        payload: dict[str, Any] = {
            "model": self._config.model,
            "messages": [_wire_message(message) for message in messages],
            "temperature": self._config.temperature,
            "max_tokens": self._config.max_tokens,
        }
        if tools:
            payload["tools"] = list(tools)
        elif self._response_format is not None:
            payload["response_format"] = copy.deepcopy(self._response_format)
        if self._config.reasoning_effort:
            payload["reasoning_effort"] = self._config.reasoning_effort
        started = time.monotonic()
        for attempt in range(self._config.max_retries + 1):
            try:
                response = self._client.chat.completions.create(**payload)
                break
            except (
                openai.APIConnectionError,
                openai.APITimeoutError,
                openai.RateLimitError,
                openai.InternalServerError,
            ) as exc:
                if attempt == self._config.max_retries:
                    raise ModelError(str(exc), retryable=True) from exc
                self._sleep(2.0**attempt)
            except openai.APIError as exc:
                raise ModelError(str(exc), retryable=False) from exc
        return _normalize(
            response, time.monotonic() - started, self._tool_call_ids, self._lock
        )


def _wire_message(message: Message) -> dict[str, Any]:
    wire: dict[str, Any] = {"role": message.role, "content": message.content}
    if message.role == "assistant" and message.tool_calls:
        wire["tool_calls"] = [
            {
                "id": call.id,
                "type": "function",
                "function": {
                    "name": call.name,
                    "arguments": call.raw_arguments or json.dumps(call.arguments or {}),
                },
            }
            for call in message.tool_calls
        ]
    if message.role == "tool":
        wire["tool_call_id"] = message.tool_call_id
        if message.name is not None:
            wire["name"] = message.name
    return wire


def _tool_call(call: Any, used_ids: set[str], lock: Lock | None = None) -> ToolCall:
    raw = call.function.arguments
    arguments = None
    parse_error = None
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            arguments = parsed
        else:
            parse_error = "Tool arguments must be a JSON object"
    except (ValueError, TypeError) as exc:
        parse_error = str(exc)
    raw_id = getattr(call, "id", None)
    with lock if lock is not None else nullcontext():
        if isinstance(raw_id, str) and raw_id and raw_id not in used_ids:
            call_id = raw_id
        else:
            call_id = f"call_{uuid4().hex}"
        used_ids.add(call_id)
    return ToolCall(
        id=call_id,
        name=call.function.name,
        arguments=arguments,
        raw_arguments=raw,
        parse_error=parse_error,
    )


def _normalize(
    response: Any,
    latency_s: float,
    used_ids: set[str],
    lock: Lock | None = None,
) -> ModelResponse:
    if not response.choices:
        raise ModelError("Model response has no choices")
    choice = response.choices[0]
    message = choice.message
    calls = tuple(_tool_call(call, used_ids, lock) for call in (message.tool_calls or ()))
    reason = choice.finish_reason
    if calls and reason == "stop":
        reason = "tool_calls"
    try:
        finish_reason = FinishReason(reason)
    except ValueError:
        finish_reason = FinishReason.OTHER
    usage = getattr(response, "usage", None)
    counts = {
        key: value
        for key in ("prompt_tokens", "completion_tokens", "total_tokens")
        if isinstance(value := getattr(usage, key, None), int)
    }
    extras = getattr(message, "model_extra", None) or {}
    reasoning = (
        getattr(message, "reasoning_content", None)
        or getattr(message, "reasoning", None)
        or extras.get("reasoning_content", "")
        or extras.get("reasoning", "")
    )
    return ModelResponse(
        message=Message(role="assistant", content=message.content or "", tool_calls=calls),
        finish_reason=finish_reason,
        model=getattr(response, "model", ""),
        latency_s=latency_s,
        usage=counts,
        reasoning=reasoning or "",
    )
