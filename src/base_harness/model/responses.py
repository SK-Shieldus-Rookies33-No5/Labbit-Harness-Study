"""Translate the public message contract to stateless OpenAI Responses requests."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping, Sequence
from threading import Lock
from typing import Any, NoReturn
from urllib.parse import urlsplit
from uuid import uuid4

from base_harness.config import ModelConfig, validate_prompt_cache_key
from base_harness.errors import ConfigError, ModelContextLimitError, ModelError
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

_CONTEXT_LIMIT_CODES = frozenset({"context_length_exceeded", "prompt_too_long", "input_too_long"})
# String tool_choice modes accepted by the Responses API. Only "none" is gated by config.
_TOOL_CHOICES = frozenset({"none", "auto", "required"})
_RETRYABLE_CODES = frozenset(
    {
        "server_error",
        "rate_limit_exceeded",
        # ChatGPT plan usage (auth_mode "openai_oauth"): availability could not be checked.
        "subscription_sharing_usage_unavailable",
        "subscription_sharing_user_unavailable",
    }
)
_TERMINAL_EVENTS = frozenset({"response.completed", "response.incomplete", "response.failed"})
# The one namespace that carries every function tool on the ChatGPT plan usage route.
OAUTH_TOOL_NAMESPACE = "base_harness"


def _bounded_error(text: str, keys: Sequence[str]) -> str:
    for key in sorted(filter(None, keys), key=len, reverse=True):
        text = text.replace(key, "[redacted]")
    return "".join(c if c.isprintable() else " " for c in text[:500])


class ResponsesAdapter:
    def __init__(
        self,
        config: ModelConfig,
        response_format: Mapping[str, Any] | None,
        *,
        error_text: Callable[[str], str] | None = None,
    ) -> None:
        self._error_text = error_text or (lambda text: _bounded_error(text, (config.api_key,)))
        self._config = config
        self._response_format = response_format
        # ChatGPT plan usage accepts a narrower request than an API key does: streamed only,
        # developer instead of system messages, function tools inside a namespace, and no
        # temperature (config already refuses max_output_tokens). See OpenAI's "Preview
        # limitations" for Sign in with ChatGPT.
        self._oauth = config.auth_mode == "openai_oauth"
        self._lock = Lock()
        self._used_ids: set[str] = set()
        # Message deliberately has no provider-specific fields. Retain encrypted reasoning
        # for tool continuations on this client, isolated by the normalized call IDs.
        self._reasoning_items: dict[tuple[str, ...], list[dict[str, Any]]] = {}

    def payload(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> dict[str, Any]:
        """Build one stateless request.

        `tool_choice=None` and no prompt_cache_key (argument or config) produce exactly the
        historical payload. `tool_choice="none"` with tools keeps the `tools` array (and so
        the cached request prefix) only when `config.supports_tool_choice_none`; otherwise the
        request is sent tool-free, which forbids tool calls the way earlier callers did.
        """
        if tool_choice is not None and tool_choice not in _TOOL_CHOICES:
            raise ModelError(f"Unsupported tool_choice: {tool_choice!r}")
        cache_key = self._prompt_cache_key(prompt_cache_key)
        if tool_choice == "none" and tools and not self._config.supports_tool_choice_none:
            tools = ()
        items: list[dict[str, Any]] = []
        for message in messages:
            if message.role == "tool":
                if not message.tool_call_id:
                    raise ModelError("Responses tool result requires tool_call_id")
                items.append(
                    {
                        "type": "function_call_output",
                        "call_id": message.tool_call_id,
                        "output": message.content,
                    }
                )
                continue
            if message.tool_calls:
                key = tuple(call.id for call in message.tool_calls)
                with self._lock:
                    items.extend(copy.deepcopy(self._reasoning_items.get(key, [])))
            if message.content or not message.tool_calls:
                role = "developer" if self._oauth and message.role == "system" else message.role
                items.append({"type": "message", "role": role, "content": message.content})
            items.extend(
                {
                    "type": "function_call",
                    "call_id": call.id,
                    "name": call.name,
                    "arguments": call.raw_arguments or json.dumps(call.arguments or {}),
                    **({"namespace": OAUTH_TOOL_NAMESPACE} if self._oauth else {}),
                }
                for call in message.tool_calls
            )
        payload: dict[str, Any] = {
            "model": self._config.model,
            "input": items,
            "store": False,
        }
        if self._oauth:
            payload["stream"] = True
        if self._config.max_output_tokens is not None:
            payload["max_output_tokens"] = self._config.max_output_tokens
        effort = self._config.reasoning_effort
        if effort:
            reasoning_cfg: dict[str, Any] = {"effort": effort}
            host = (urlsplit(self._config.base_url).hostname or "").lower()
            if effort != "none" and (self._oauth or host == "api.openai.com"):
                reasoning_cfg["summary"] = "auto"
            payload["reasoning"] = reasoning_cfg
        if effort != "none":
            payload["include"] = ["reasoning.encrypted_content"]
        elif not self._oauth:
            payload["temperature"] = self._config.temperature
        if tools:
            payload["tools"] = [_wire_tool(tool) for tool in tools]
            if self._oauth:
                payload["tools"] = [
                    {
                        "type": "namespace",
                        "name": OAUTH_TOOL_NAMESPACE,
                        "description": "Tools provided by the base-harness runtime.",
                        "tools": payload["tools"],
                    }
                ]
            if tool_choice is not None:
                payload["tool_choice"] = tool_choice
        if (not tools or tool_choice == "none") and self._response_format is not None:
            fmt = copy.deepcopy(dict(self._response_format))
            if fmt.get("type") == "json_schema":
                fmt = {"type": "json_schema", **fmt["json_schema"]}
            payload["text"] = {"format": fmt}
        if cache_key is not None:
            payload["prompt_cache_key"] = cache_key
        if self._config.access_programs_cyber:
            payload["access_programs"] = {"cyber": self._config.access_programs_cyber}
        return payload

    def estimate_payload_bytes(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> int:
        payload = self.payload(
            messages, tools, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )
        return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _prompt_cache_key(self, override: str | None) -> str | None:
        key = override if override is not None else self._config.prompt_cache_key
        if key is None:
            return None
        try:
            validate_prompt_cache_key(key)
        except ConfigError as exc:
            raise ModelError(str(exc)) from None
        if self._config.api_key and key == self._config.api_key:
            raise ModelError("prompt_cache_key must not be a secret")
        return key

    def completed(self, events: Any) -> Any:
        """Read a streamed request to its terminal event and return that event's response.

        A stream that ends early, or reports an error event, did not produce a response.
        """
        try:
            for event in events:
                kind = getattr(event, "type", None)
                if not isinstance(kind, str):
                    raise ModelError("Malformed Responses event type")
                if kind in _TERMINAL_EVENTS:
                    response = getattr(event, "response", None)
                    if response is None or getattr(response, "status", None) != kind.split(".")[1]:
                        raise ModelError("Malformed Responses terminal event")
                    return response
                if kind == "error":
                    self._failure(getattr(event, "code", None))
        finally:
            if callable(close := getattr(events, "close", None)):
                close()
        raise ModelError("Responses stream ended without a terminal event", retryable=True)

    def _failure(self, code: Any) -> NoReturn:
        provider_code = code.strip().lower() if isinstance(code, str) else None
        detail = self._error_text(code) if isinstance(code, str) else "unknown"
        message = f"Responses request failed ({detail})"
        if provider_code in _CONTEXT_LIMIT_CODES:
            raise ModelContextLimitError(message, provider_code=provider_code)
        raise ModelError(message, retryable=provider_code in _RETRYABLE_CODES)

    def normalize(self, response: Any, latency_s: float) -> ModelResponse:
        status = getattr(response, "status", None)
        error = getattr(response, "error", None)
        if error is not None or status == "failed":
            self._failure(getattr(error, "code", None))
        if not isinstance(status, str) or status not in {"completed", "incomplete"}:
            raise ModelError("Unexpected Responses status")
        output = getattr(response, "output", None)
        if not isinstance(output, list):
            raise ModelError("Malformed Responses output: expected a list")
        texts: list[str] = []
        calls: list[ToolCall] = []
        reasoning: list[str] = []
        reasoning_items: list[dict[str, Any]] = []
        refused = False
        for item in output:
            kind = getattr(item, "type", None)
            if kind == "function_call":
                calls.append(self._tool_call(item))
            elif kind == "message":
                content = getattr(item, "content", None)
                if not isinstance(content, list):
                    raise ModelError("Malformed Responses message content")
                for part in content:
                    part_type = getattr(part, "type", None)
                    if part_type == "output_text":
                        texts.append(_string(part, "text"))
                    elif part_type == "refusal":
                        texts.append(_string(part, "refusal"))
                        refused = True
                    else:
                        raise ModelError("Unsupported Responses content type")
            elif kind == "reasoning":
                for field in ("summary", "content"):
                    if not isinstance(getattr(item, field, None) or (), (list, tuple)):
                        raise ModelError("Malformed Responses reasoning")
                for summary in getattr(item, "summary", None) or ():
                    reasoning.append(_string(summary, "text"))
                for part in getattr(item, "content", None) or ():
                    reasoning.append(_string(part, "text"))
                encrypted = getattr(item, "encrypted_content", None)
                if isinstance(encrypted, str) and encrypted:
                    reasoning_items.append(
                        {
                            "type": "reasoning",
                            "id": _string(item, "id"),
                            "summary": [],
                            "encrypted_content": encrypted,
                        }
                    )
            else:
                raise ModelError("Unsupported Responses output type")
        if status == "completed" and not any(texts) and not calls and not refused:
            raise ModelError("Responses output has no message or function calls")
        reason = FinishReason.TOOL_CALLS if calls else FinishReason.STOP
        if status == "incomplete":
            details = getattr(response, "incomplete_details", None)
            incomplete_reason = getattr(details, "reason", None)
            if incomplete_reason == "max_output_tokens":
                reason = FinishReason.LENGTH
            elif incomplete_reason == "content_filter" or refused:
                reason = FinishReason.REFUSAL
            else:
                reason = FinishReason.OTHER
        elif refused:
            reason = FinishReason.REFUSAL
        if calls and reasoning_items:
            with self._lock:
                self._reasoning_items[tuple(call.id for call in calls)] = reasoning_items
        return ModelResponse(
            message=Message("assistant", "".join(texts), tuple(calls)),
            finish_reason=reason,
            model=getattr(response, "model", "") or "",
            latency_s=latency_s,
            usage=_usage(getattr(response, "usage", None)),
            reasoning="".join(reasoning),
        )

    def _tool_call(self, item: Any) -> ToolCall:
        raw = _string(item, "arguments")
        name = _string(item, "name")
        raw_id = _string(item, "call_id")
        if not name or not raw_id:
            raise ModelError("Malformed Responses function call: missing name or call_id")
        arguments = None
        parse_error = None
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                arguments = parsed
            else:
                parse_error = "Tool arguments must be a JSON object"
        except (ValueError, RecursionError) as exc:
            parse_error = str(exc)
        with self._lock:
            call_id = raw_id if raw_id not in self._used_ids else f"call_{uuid4().hex}"
            self._used_ids.add(call_id)
        return ToolCall(call_id, name, arguments, raw, parse_error)


def _usage(usage: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    prompt = getattr(usage, "input_tokens", None)
    output = getattr(usage, "output_tokens", None)
    total = getattr(usage, "total_tokens", None)
    if type(prompt) is int and prompt >= 0:
        counts["prompt_tokens"] = prompt
        # Both counts are included in input_tokens. Keep omitting zero cache counts.
        details = getattr(usage, "input_tokens_details", None)
        cache = {
            target: value
            for source, target in (
                ("cached_tokens", "cached_tokens"),
                ("cache_write_tokens", "cache_creation_tokens"),
            )
            if type(value := getattr(details, source, None)) is int and value > 0
        }
        if sum(cache.values()) <= prompt:
            counts.update(cache)
    if type(output) is int and output >= 0:
        counts["completion_tokens"] = output
    if "prompt_tokens" in counts and "completion_tokens" in counts:
        if total is None or (type(total) is int and total == prompt + output):
            counts["total_tokens"] = prompt + output
    elif (
        (prompt is None or "prompt_tokens" in counts)
        and (output is None or "completion_tokens" in counts)
        and type(total) is int
        and total >= max(prompt or 0, output or 0)
    ):
        counts["total_tokens"] = total
    return counts


def _string(item: Any, key: str) -> str:
    value = getattr(item, key, None)
    if not isinstance(value, str):
        raise ModelError(f"Malformed Responses item: {key} must be a string")
    return value


def _wire_tool(tool: dict[str, Any]) -> dict[str, Any]:
    function = tool.get("function")
    if tool.get("type") != "function" or not isinstance(function, dict):
        raise ModelError("Responses mode supports function tool schemas only")
    # Responses defaults to strict schemas. Existing tools allow optional properties;
    # preserve that behavior unless the caller explicitly opts into strict validation.
    return {"type": "function", "strict": False, **copy.deepcopy(function)}
