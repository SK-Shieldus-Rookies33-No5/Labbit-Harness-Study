"""Synchronous native Anthropic Messages API client implementing the harness model contract.

The public message contract is OpenAI-shaped (`Message`, function tool schemas). This module
translates it to the Messages API wire format over plain HTTPX and normalizes the reply back
into a `ModelResponse`, with the same retry, deadline and exchange-capture behavior as
`OpenAICompatClient`.
"""

from __future__ import annotations

import copy
import json
import math
import re
import time
import zlib
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from threading import Lock
from typing import Any
from uuid import uuid4

import httpx

from base_harness.config import ModelConfig, validate_prompt_cache_key
from base_harness.deadline import DeadlineExceeded, current_deadline, effective_timeout
from base_harness.errors import ConfigError, ModelContextLimitError, ModelError
from base_harness.model.exchanges import active_call
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

DEFAULT_MAX_TOKENS = 16384
# Statuses worth retrying; 529 is Anthropic's overloaded_error.
_RETRYABLE_STATUSES = frozenset({408, 409, 429, 500, 502, 503, 504, 529})
_CONTEXT_LIMIT_MESSAGES = (
    "prompt is too long",
    "input is too long",
    "context_length_exceeded",
    "context length exceeded",
    "exceeds the context window",
    "maximum context length",
    "exceed context limit",  # "input length and `max_tokens` exceed context limit: a + b > c"
)
# Bounds on per-client state and on what a provider can make us read or echo.
_THINKING_CACHE_SIZE = 256
_USED_IDS_CACHE_SIZE = 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_MAX_ERROR_DETAIL_CHARS = 500
_MAX_BACKOFF_EXPONENT = 30
_PROVIDER_CODE = re.compile(r"[a-z0-9_.-]{1,64}\Z")
_UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_TOOL_CHOICES = frozenset({"none", "auto", "required"})
# Anthropic effort levels; "minimal" (an OpenAI level) maps to the lowest one.
_EFFORTS = {
    "minimal": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "xhigh": "xhigh",
    "max": "max",
}
_CACHEABLE_TYPES = frozenset({"text", "tool_use", "tool_result"})
_EPHEMERAL = {"type": "ephemeral"}
_EMPTY_TEXT = "(empty)"


def messages_url(base_url: str) -> str:
    """`https://api.anthropic.com[/v1]` -> `.../v1/messages`; a full endpoint is kept."""
    base = base_url.rstrip("/")
    if base.endswith("/messages"):
        return base
    if base.endswith("/v1"):
        return base + "/messages"
    return base + "/v1/messages"


class _HTTPStatusError(Exception):
    def __init__(self, response: httpx.Response, body: bytes) -> None:
        super().__init__(response.status_code)
        self.status_code = response.status_code
        self.headers = response.headers
        self.body = body


class AnthropicAdapter:
    """Build Messages API payloads and normalize responses; stateless apart from thinking."""

    def __init__(self, config: ModelConfig, response_format: Mapping[str, Any] | None) -> None:
        self._config = config
        self._response_format = response_format
        self._lock = Lock()
        # Both caches are bounded FIFOs so a long run cannot grow them without limit.
        self._used_ids: OrderedDict[str, None] = OrderedDict()
        # Message has no provider fields. Thinking blocks (with signatures) that preceded a
        # tool call are replayed on the continuation, keyed by the normalized call IDs.
        self._thinking: OrderedDict[tuple[str, ...], list[dict[str, Any]]] = OrderedDict()

    # ------------------------------------------------------------------ request
    def payload(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> dict[str, Any]:
        """Build one stateless request.

        Prompt-cache breakpoints: the last tool, the last system block, the latest turn and
        the previous user turn (at most 4, the API limit). `tool_choice="none"` always keeps
        `tools` with `{"type": "none"}`: the API rejects a tool-free request whose history
        holds tool_use or tool_result blocks.
        """
        if tool_choice is not None and tool_choice not in _TOOL_CHOICES:
            raise ModelError(f"Unsupported tool_choice: {tool_choice!r}")
        # The Messages API has no routing key; validate it for parity, then drop it.
        self._check_prompt_cache_key(prompt_cache_key)
        thinking = self._thinking_config()
        if tool_choice == "required" and tools and thinking is not None:
            # Forced tool use ({"type": "any"}) is rejected while thinking is enabled.
            raise ModelError(
                "tool_choice 'required' cannot be combined with Anthropic thinking; "
                "set reasoning effort 'none' or use tool_choice 'auto'"
            )
        system, wire_messages = self._messages(messages)
        payload: dict[str, Any] = {
            "model": self._config.model,
            "max_tokens": self._max_tokens(),
        }
        if system:
            system[-1]["cache_control"] = dict(_EPHEMERAL)
            payload["system"] = system
        _mark_message_breakpoints(wire_messages)
        payload["messages"] = wire_messages
        if thinking is not None:
            # Adaptive thinking; sampling parameters are rejected while thinking is on.
            payload["thinking"] = {"type": "adaptive"}
            payload["output_config"] = {"effort": thinking}
        elif self._config.reasoning_effort == "none":
            # Explicitly non-thinking: the only case where temperature is safe to send.
            payload["thinking"] = {"type": "disabled"}
            payload["temperature"] = self._config.temperature
        if tools:
            wire_tools = [_wire_tool(tool) for tool in tools]
            wire_tools[-1]["cache_control"] = dict(_EPHEMERAL)
            payload["tools"] = wire_tools
            if tool_choice is not None:
                payload["tool_choice"] = {
                    "auto": {"type": "auto"},
                    "required": {"type": "any"},
                    "none": {"type": "none"},
                }[tool_choice]
        if (not tools or tool_choice == "none") and self._response_format is not None:
            fmt = _output_format(self._response_format)
            if fmt is not None:
                payload.setdefault("output_config", {})["format"] = fmt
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

    def _thinking_config(self) -> str | None:
        """The Anthropic effort for adaptive thinking, or None when thinking is not requested.

        An empty effort sends neither thinking nor sampling fields (provider defaults);
        "none" disables thinking explicitly.
        """
        effort = self._config.reasoning_effort
        if not effort or effort == "none":
            return None
        mapped = _EFFORTS.get(effort)
        if mapped is None:
            raise ModelError(
                f"Unsupported reasoning effort for Anthropic: {_bounded(effort, self._redact)}"
            )
        return mapped

    def _redact(self, text: str) -> str:
        return _redact_secrets(text, self._config.api_key)

    def _max_tokens(self) -> int:
        value = self._config.max_output_tokens
        return value if type(value) is int and value > 0 else DEFAULT_MAX_TOKENS

    def _check_prompt_cache_key(self, override: str | None) -> None:
        key = override if override is not None else self._config.prompt_cache_key
        if key is None:
            return
        try:
            validate_prompt_cache_key(key)
        except ConfigError as exc:
            raise ModelError(str(exc)) from None
        if self._config.api_key and key == self._config.api_key:
            raise ModelError("prompt_cache_key must not be a secret")

    def _messages(
        self, messages: Sequence[Message]
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        system: list[dict[str, Any]] = []
        wire: list[dict[str, Any]] = []
        leading = True
        for message in messages:
            if message.role == "system":
                if leading:
                    if message.content.strip():
                        system.append({"type": "text", "text": message.content})
                    continue
                # A later system message keeps its position (and the cached prefix) as a
                # user-turn note instead of rewriting the top-level system prompt.
                _append(wire, "user", [_text(f"[system]\n{message.content}")])
                continue
            leading = False
            if message.role == "tool":
                if not message.tool_call_id:
                    raise ModelError("Anthropic tool result requires tool_call_id")
                block: dict[str, Any] = {
                    "type": "tool_result",
                    "tool_use_id": message.tool_call_id,
                }
                if message.content.strip():
                    block["content"] = message.content
                _append(wire, "user", [block])
            elif message.role == "assistant":
                blocks: list[dict[str, Any]] = []
                if message.tool_calls:
                    key = tuple(call.id for call in message.tool_calls)
                    with self._lock:
                        blocks.extend(copy.deepcopy(self._thinking.get(key, [])))
                if message.content.strip():
                    blocks.append(_text(message.content))
                blocks.extend(
                    {
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": _tool_input(call),
                    }
                    for call in message.tool_calls
                )
                _append(wire, "assistant", blocks or [_text(_EMPTY_TEXT)])
            elif message.role == "user":
                _append(wire, "user", [_text(message.content)])
            else:
                raise ModelError(f"Unsupported message role for Anthropic: {message.role!r}")
        return system, wire

    # ----------------------------------------------------------------- response
    def normalize(self, data: Any, latency_s: float) -> ModelResponse:
        if not isinstance(data, dict):
            raise ModelError("Malformed Anthropic response: expected a JSON object")
        if data.get("type") == "error":
            kind = _error_type(data, self._redact)
            raise ModelError(f"Anthropic request failed ({kind or 'unknown'})")
        if data.get("type") != "message":
            raise ModelError("Malformed Anthropic response: type must be 'message'")
        content = data.get("content")
        if not isinstance(content, list):
            raise ModelError("Malformed Anthropic response: content must be a list")
        texts: list[str] = []
        calls: list[ToolCall] = []
        reasoning: list[str] = []
        thinking: list[dict[str, Any]] = []
        for block in content:
            kind = block.get("type") if isinstance(block, dict) else None
            if kind == "text":
                texts.append(_field(block, "text"))
            elif kind == "tool_use":
                calls.append(self._tool_call(block))
            elif kind == "thinking":
                text = _field(block, "thinking")
                reasoning.append(text)
                signature = block.get("signature")
                if isinstance(signature, str) and signature:
                    thinking.append({"type": "thinking", "thinking": text, "signature": signature})
            elif kind == "redacted_thinking":
                thinking.append({"type": "redacted_thinking", "data": _field(block, "data")})
            else:
                raise ModelError(
                    f"Unsupported Anthropic content type: {_bounded(kind, self._redact)}"
                )
        stop = data.get("stop_reason")
        if stop in {"end_turn", "stop_sequence", "tool_use", None}:
            reason = FinishReason.TOOL_CALLS if calls else FinishReason.STOP
        elif stop in {"max_tokens", "model_context_window_exceeded"}:
            reason = FinishReason.LENGTH
        elif stop == "refusal":
            reason = FinishReason.REFUSAL
        else:
            reason = FinishReason.OTHER
        if calls and thinking:
            with self._lock:
                self._thinking[tuple(call.id for call in calls)] = thinking
                while len(self._thinking) > _THINKING_CACHE_SIZE:
                    self._thinking.popitem(last=False)
        model = data.get("model")
        return ModelResponse(
            message=Message("assistant", "".join(texts), tuple(calls)),
            finish_reason=reason,
            model=model if isinstance(model, str) else "",
            latency_s=latency_s,
            usage=_usage(data.get("usage")),
            reasoning="".join(reasoning),
        )

    def _tool_call(self, block: dict[str, Any]) -> ToolCall:
        name = _field(block, "name")
        raw_id = _field(block, "id")
        if not name or not raw_id:
            raise ModelError("Malformed Anthropic tool_use: missing name or id")
        value = block.get("input")
        raw = json.dumps(value if value is not None else {}, ensure_ascii=False)
        arguments = value if isinstance(value, dict) else None
        parse_error = None if arguments is not None else "Tool arguments must be a JSON object"
        with self._lock:
            call_id = raw_id if raw_id not in self._used_ids else f"toolu_{uuid4().hex}"
            self._used_ids[call_id] = None
            while len(self._used_ids) > _USED_IDS_CACHE_SIZE:
                self._used_ids.popitem(last=False)
        return ToolCall(call_id, name, arguments, raw, parse_error)


class AnthropicClient:
    """Call the Anthropic Messages API with bounded retries and normalized results."""

    def __init__(
        self,
        config: ModelConfig,
        *,
        client: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
        response_format: Mapping[str, Any] | None = None,
        capture_transport: bool = False,
    ) -> None:
        """An injected HTTPX client remains owned by its caller.

        response_format json_schema becomes `output_config.format` on tool-free requests;
        json_object has no native equivalent and is left to the prompt. Callers must still
        validate returned content.
        """
        if response_format is not None and (
            not isinstance(response_format, Mapping) or not response_format
        ):
            raise ValueError("response_format must be a nonempty mapping")
        self._config = config
        self._owns_client = client is None
        self._client = client if client is not None else httpx.Client(timeout=config.timeout_s)
        self._sleep = sleep
        self._capture_transport = capture_transport
        self._url = messages_url(config.base_url)
        self._adapter = AnthropicAdapter(config, copy.deepcopy(response_format))

    def close(self) -> None:
        """Close the HTTPX client only when this instance created it."""
        if self._owns_client:
            self._client.close()

    @property
    def model_config(self) -> ModelConfig:
        return self._config

    @property
    def supports_tool_choice_none(self) -> bool:
        """The Messages API always accepts tools with `{"type": "none"}`."""
        return True

    @property
    def can_capture_exchanges(self) -> bool:
        return (
            self._capture_transport
            and isinstance(self._client, httpx.Client)
            and isinstance(self._config.api_key, str)
            and bool(self._config.api_key)
        )

    @property
    def exchange_api_key(self) -> str:
        return self._config.api_key

    def estimate_payload_bytes(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> int:
        return self._adapter.estimate_payload_bytes(
            messages, tools, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse:
        payload = self._adapter.payload(
            messages, tools, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        started = time.monotonic()
        for attempt in range(self._config.max_retries + 1):
            last = attempt == self._config.max_retries
            try:
                data = self._send(body)
                return self._adapter.normalize(data, time.monotonic() - started)
            except httpx.TransportError as exc:
                message = "Anthropic transport error: " + _bounded(
                    f"{type(exc).__name__}: {exc}", self._redact, quote=False
                )
                if last:
                    raise ModelError(message, retryable=True) from None
                self._backoff(attempt, None)
            except httpx.HTTPError as exc:  # decoding errors: not worth retrying
                message = "Anthropic HTTP error: " + _bounded(
                    f"{type(exc).__name__}: {exc}", self._redact, quote=False
                )
                raise ModelError(message, retryable=False) from None
            except _HTTPStatusError as exc:
                message, error_type = self._status_message(exc)
                if exc.status_code in _RETRYABLE_STATUSES or exc.status_code >= 500:
                    if last:
                        raise ModelError(message, retryable=True) from None
                    self._backoff(attempt, exc.headers)
                    continue
                if 300 <= exc.status_code < 400:
                    # Never follow: a redirect could forward x-api-key to another origin.
                    raise ModelError(
                        f"Anthropic API returned redirect {exc.status_code}; redirects are "
                        "not followed",
                        retryable=False,
                    ) from None
                if exc.status_code == 413:
                    # Payload bytes over the request size limit, not a token-window error.
                    raise ModelError(
                        f"Anthropic request payload too large (HTTP 413): {message}",
                        retryable=False,
                    ) from None
                lowered = message.lower()
                if exc.status_code == 400 and any(
                    pattern in lowered for pattern in _CONTEXT_LIMIT_MESSAGES
                ):
                    raise ModelContextLimitError(message, provider_code=error_type) from None
                raise ModelError(message, retryable=False) from None
        raise ModelError("max_retries must be nonnegative")

    # ------------------------------------------------------------------ transport
    def _send(self, body: bytes) -> Any:
        timeout = self._timeout()
        request = self._client.build_request(
            "POST",
            self._url,
            content=body,
            headers={
                "x-api-key": self._config.api_key,
                "anthropic-version": self._config.anthropic_version,
                "content-type": "application/json",
                "accept": "application/json",
                # Only codings the bounded reader can inflate incrementally.
                "accept-encoding": "gzip, deflate",
            },
            timeout=timeout,
        )
        # Only the request body is recorded (never headers, so never x-api-key).
        call = active_call.get() if self._capture_transport else None
        if call is not None:
            call.request(body)
            call.capture.check()
        try:
            response = self._client.send(request, stream=True, follow_redirects=False)
        except Exception:
            if call is not None:
                call.response("not_received")
            raise
        try:
            status = response.status_code
            encoding = response.headers.get("content-encoding")
            if 300 <= status < 400:
                # Decide before touching the body: a redirect is never followed, and a read
                # error on its body must not turn this into a retry.
                if call is not None:
                    call.response("interrupted", status, encoding)
                raise ModelError(
                    f"Anthropic API returned redirect {status}; redirects are not followed",
                    retryable=False,
                )
            try:
                raw = _read_bounded(response, time.monotonic() + timeout, self._redact)
            except _ResponseTooLarge as exc:
                if call is not None:
                    call.response(
                        "interrupted",
                        status,
                        encoding,
                        observed_bytes=exc.observed,
                        wire_bytes=response.num_bytes_downloaded or None,
                    )
                raise ModelError(
                    f"Anthropic response exceeds {MAX_RESPONSE_BYTES} bytes", retryable=False
                ) from None
            except Exception as exc:
                if call is not None:
                    call.response(
                        "decoding_failed"
                        if isinstance(exc, httpx.DecodingError)
                        else "interrupted",
                        status,
                        encoding,
                        wire_bytes=response.num_bytes_downloaded or None,
                    )
                raise
            if call is not None:
                call.response(
                    "received",
                    status,
                    encoding,
                    raw,
                    wire_bytes=response.num_bytes_downloaded or None,
                )
        finally:
            response.close()
        if status >= 300:
            raise _HTTPStatusError(response, raw)
        try:
            return json.loads(raw)
        except (ValueError, RecursionError):
            raise ModelError("Malformed Anthropic response: invalid JSON") from None

    def _timeout(self) -> float:
        """min(provider timeout_s, deadline request cap, remaining phase time).

        Raises DeadlineExceeded (a ModelError) when no time remains.
        """
        timeout = effective_timeout(self._config.timeout_s)
        return self._config.timeout_s if timeout is None else min(timeout, self._config.timeout_s)

    def _status_message(self, exc: _HTTPStatusError) -> tuple[str, str | None]:
        try:
            data = json.loads(exc.body)
        except (ValueError, RecursionError):
            data = None
        detail = ""
        if isinstance(data, dict) and isinstance(data.get("error"), dict):
            msg = data["error"].get("message")
            detail = msg if isinstance(msg, str) else ""
        if not detail:
            # The whole (already size-capped) body: slicing first could split a key.
            detail = exc.body.decode("utf-8", "replace")
        # _bounded redacts before it truncates, so no part of a key survives the cut.
        detail = _bounded(detail, self._redact, quote=False)
        error_type = _error_type(data, self._redact) if isinstance(data, dict) else None
        label = f" ({error_type})" if error_type else ""
        return self._redact(f"Anthropic API error {exc.status_code}{label}: {detail}"), error_type

    def _redact(self, text: str) -> str:
        return _redact_secrets(text, self._config.api_key)

    def _backoff(self, attempt: int, headers: httpx.Headers | None) -> None:
        base = float(self._config.retry_backoff_base_s)
        cap = float(self._config.retry_backoff_max_s)
        delay = min(base * (2.0 ** min(attempt, _MAX_BACKOFF_EXPONENT)), cap)
        retry_after = _retry_after_seconds(headers)
        if retry_after is not None:
            delay = min(max(delay, retry_after), cap)
        deadline = current_deadline()
        if deadline is not None:
            remaining = deadline.remaining()
            if remaining is not None and remaining <= delay:
                raise DeadlineExceeded(f"{deadline.label} deadline leaves no time to retry")
        self._sleep(delay)


# ---------------------------------------------------------------------- helpers
class _ResponseTooLarge(Exception):
    def __init__(self, observed: int) -> None:
        super().__init__(observed)
        self.observed = observed


# Output bound of one decompression step; raw bytes read past the cap before giving up.
_INFLATE_PIECE = 65_536
_RAW_READ_SLACK = 65_536
_SUPPORTED_CODINGS = frozenset({"gzip", "x-gzip", "deflate"})
_MAX_STACKED_CODINGS = 4


class _Inflater:
    """One bounded incremental gzip or deflate layer (see common/http.py).

    gzip may hold several concatenated members (RFC 1952 2.2); each is inflated in turn
    under the same caps, and `finish` rejects an unfinished member or trailing bytes.
    """

    def __init__(self, coding: str, check: Callable[[], None]) -> None:
        self._gzip = coding != "deflate"
        self._check = check
        self._obj = self._new()
        self._first = True
        self._fed = False  # input went into the current member/stream

    def _new(self) -> Any:
        return zlib.decompressobj(zlib.MAX_WBITS | 16 if self._gzip else zlib.MAX_WBITS)

    def pieces(self, data: bytes) -> Iterator[bytes]:
        while data:
            self._check()  # once per step, member transitions included
            if self._obj.eof:
                if not self._gzip:
                    return  # bytes after a deflate stream are dropped, as httpx does
                self._obj = self._new()  # the next gzip member starts with `data`
                self._fed = False
            try:
                piece = self._obj.decompress(data, _INFLATE_PIECE)
            except zlib.error:
                if self._gzip or not self._first:
                    raise
                self._obj = zlib.decompressobj(-zlib.MAX_WBITS)  # raw deflate, as httpx
                piece = self._obj.decompress(data, _INFLATE_PIECE)
            self._first = False
            self._fed = True
            # At the end of a member the rest of the input is in unused_data only; before
            # it, input held back by the output bound is in unconsumed_tail only.
            data = self._obj.unused_data if self._obj.eof else self._obj.unconsumed_tail
            if piece:
                yield piece
            elif not data:
                break

    def finish(self) -> Iterator[bytes]:
        """What is still buffered once the input has ended, in bounded pieces."""
        while True:
            self._check()
            piece = self._obj.decompress(b"", _INFLATE_PIECE)
            if not piece:
                break
            yield piece
        rest = self._obj.flush()
        if rest:
            yield rest
        if self._gzip and self._fed and not self._obj.eof:
            raise zlib.error("incomplete gzip member or trailing bytes at end of body")


def _read_bounded(
    response: httpx.Response,
    read_deadline: float,
    redact: Callable[[str], str] | None = None,
) -> bytes:
    """Read the decoded body up to MAX_RESPONSE_BYTES within the request timeout.

    Raw bytes come from `iter_raw` and each Content-Encoding layer is inflated in pieces of
    at most _INFLATE_PIECE bytes, so neither the size cap nor the deadline (HTTPX read
    timeouts apply per chunk only) can be outrun by a compressed or slowly dripping body.
    """

    def check_deadline() -> None:
        if time.monotonic() > read_deadline:
            raise httpx.ReadTimeout("Anthropic response read exceeded the request timeout")

    if response.is_stream_consumed:
        # Already read in full before this point (an in-memory transport or a hook): there
        # is nothing left to bound, only to check.
        content = response.content
        if len(content) > MAX_RESPONSE_BYTES:
            raise _ResponseTooLarge(len(content))
        check_deadline()
        return content
    codings = [
        coding.strip().lower()
        for coding in response.headers.get_list("content-encoding", split_commas=True)
        if coding.strip() and coding.strip().lower() != "identity"
    ]
    if len(codings) > _MAX_STACKED_CODINGS or not set(codings) <= _SUPPORTED_CODINGS:
        # Echo the provider's header only redacted, before any case change or cut.
        header = ", ".join(response.headers.get_list("content-encoding"))
        scrub = redact if redact is not None else (lambda text: _redact_secrets(text, None))
        raise httpx.DecodingError(
            f"unsupported content-encoding: {_bounded(header, scrub, quote=False)}",
            request=response.request,
        )
    stages = [_Inflater(coding, check_deadline) for coding in reversed(codings)]
    out = bytearray()

    def emit(index: int, data: bytes) -> None:
        if index == len(stages):
            out.extend(data)
            if len(out) > MAX_RESPONSE_BYTES:
                raise _ResponseTooLarge(len(out))
            return
        for piece in stages[index].pieces(data):
            check_deadline()
            emit(index + 1, piece)

    raw_size = 0
    try:
        for chunk in response.iter_raw():
            raw_size += len(chunk)
            if raw_size > MAX_RESPONSE_BYTES + _RAW_READ_SLACK:
                raise _ResponseTooLarge(max(raw_size, len(out)))
            check_deadline()
            emit(0, chunk)
        for index, stage in enumerate(stages):
            for piece in stage.finish():
                check_deadline()
                emit(index + 1, piece)
    except zlib.error as exc:
        raise httpx.DecodingError(str(exc), request=response.request) from None
    return bytes(out)


def _redact_secrets(text: str, api_key: str | None) -> str:
    """Replace the configured key and every key registered with an active capture."""
    keys = {api_key}
    if (call := active_call.get()) is not None:
        keys.update(call.capture.keys)
    for key in sorted(filter(None, keys), key=len, reverse=True):
        text = text.replace(key, "[redacted]")
    return text


def _bounded(value: object, redact: Callable[[str], str], *, quote: bool = True) -> str:
    """Provider-controlled text for an error message: redacted first, then printable and
    length-bounded, so truncation can never leave part of a secret behind."""
    text = value if isinstance(value, str) else repr(value)
    text = _UNPRINTABLE.sub(" ", redact(text))
    if len(text) > _MAX_ERROR_DETAIL_CHARS:
        text = text[:_MAX_ERROR_DETAIL_CHARS] + "...[truncated]"
    return repr(text) if quote else text


def _text(text: str) -> dict[str, Any]:
    return {"type": "text", "text": text if text.strip() else _EMPTY_TEXT}


def _append(wire: list[dict[str, Any]], role: str, blocks: list[dict[str, Any]]) -> None:
    """Merge consecutive same-role turns so the request strictly alternates."""
    if wire and wire[-1]["role"] == role:
        wire[-1]["content"].extend(blocks)
    else:
        wire.append({"role": role, "content": list(blocks)})


def _mark_message_breakpoints(wire: list[dict[str, Any]]) -> None:
    """Mark the latest turn and the previous user turn; tools and system make at most 4."""
    targets: list[dict[str, Any]] = []
    if wire:
        targets.append(wire[-1])
        previous = next((m for m in reversed(wire[:-1]) if m["role"] == "user"), None)
        if previous is not None:
            targets.append(previous)
    for message in targets:
        for block in reversed(message["content"]):
            if block.get("type") in _CACHEABLE_TYPES:
                block["cache_control"] = dict(_EPHEMERAL)
                break


def _tool_input(call: ToolCall) -> dict[str, Any]:
    if isinstance(call.arguments, dict):
        return copy.deepcopy(call.arguments)
    if call.raw_arguments:
        try:
            parsed = json.loads(call.raw_arguments)
        except (ValueError, RecursionError):
            return {}
        if isinstance(parsed, dict):
            return parsed
    return {}


def _wire_tool(tool: dict[str, Any]) -> dict[str, Any]:
    function = tool.get("function")
    if tool.get("type") != "function" or not isinstance(function, dict):
        raise ModelError("Anthropic mode supports function tool schemas only")
    name = function.get("name")
    if not isinstance(name, str) or not name:
        raise ModelError("Anthropic tool schema requires a name")
    schema = function.get("parameters")
    wire: dict[str, Any] = {
        "name": name,
        "input_schema": copy.deepcopy(schema)
        if isinstance(schema, dict)
        else {"type": "object", "properties": {}},
    }
    description = function.get("description")
    if isinstance(description, str) and description:
        wire["description"] = description
    if function.get("strict") is True:
        wire["strict"] = True
    return wire


def _output_format(response_format: Mapping[str, Any]) -> dict[str, Any] | None:
    """json_schema maps to structured outputs; json_object has no native equivalent."""
    if response_format.get("type") != "json_schema":
        return None
    spec = response_format.get("json_schema")
    schema = spec.get("schema") if isinstance(spec, Mapping) else None
    if not isinstance(schema, Mapping):
        raise ModelError("response_format json_schema requires a schema object")
    return {"type": "json_schema", "schema": copy.deepcopy(dict(schema))}


def _usage(usage: Any) -> dict[str, int]:
    """`input_tokens` excludes cache reads and writes; prompt_tokens is their sum."""
    if not isinstance(usage, dict):
        return {}

    def count(key: str) -> int | None:
        value = usage.get(key)
        return value if type(value) is int and value >= 0 else None

    uncached = count("input_tokens")
    read = count("cache_read_input_tokens")
    written = count("cache_creation_input_tokens")
    output = count("output_tokens")
    counts: dict[str, int] = {}
    if uncached is not None:
        counts["prompt_tokens"] = uncached + (read or 0) + (written or 0)
    if output is not None:
        counts["completion_tokens"] = output
    if uncached is not None and output is not None:
        counts["total_tokens"] = counts["prompt_tokens"] + output
    if read is not None:
        counts["cached_tokens"] = read
    if written is not None:
        counts["cache_creation_tokens"] = written
    return counts


def _error_type(data: dict[str, Any], redact: Callable[[str], str]) -> str | None:
    """The provider error type when it is a short plain identifier holding no secret."""
    error = data.get("error")
    kind = error.get("type") if isinstance(error, dict) else None
    if not isinstance(kind, str) or not _PROVIDER_CODE.fullmatch(kind):
        return None
    return kind if redact(kind) == kind else None


def _field(block: dict[str, Any], key: str) -> str:
    value = block.get(key)
    if not isinstance(value, str):
        raise ModelError(f"Malformed Anthropic block: {key} must be a string")
    return value


def _retry_after_seconds(headers: httpx.Headers | None) -> float | None:
    if headers is None:
        return None
    raw = headers.get("retry-after")
    if not isinstance(raw, str):
        return None
    try:
        value = float(raw.strip())
    except ValueError:
        return None
    if not math.isfinite(value) or value < 0.0:
        return None
    return value
