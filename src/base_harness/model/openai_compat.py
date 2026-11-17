"""Synchronous OpenAI Responses client implementing the harness model contract."""

from __future__ import annotations

import copy
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import openai

from base_harness.config import ModelConfig
from base_harness.deadline import DeadlineExceeded, current_deadline, effective_timeout
from base_harness.errors import ModelError
from base_harness.model.responses import ResponsesAdapter
from base_harness.types import Message, ModelResponse


class OpenAICompatClient:
    """Call the Responses API with bounded retries and normalized results."""

    def __init__(
        self,
        config: ModelConfig,
        *,
        client: openai.OpenAI | None = None,
        sleep: Callable[[float], None] = time.sleep,
        response_format: Mapping[str, Any] | None = None,
    ) -> None:
        """An injected SDK client remains owned by its caller.

        An optional response_format hint is translated to Responses text.format for
        tool-free requests. Callers must still validate returned content.
        """
        if response_format is not None and (
            not isinstance(response_format, Mapping) or not response_format
        ):
            raise ValueError("response_format must be a nonempty mapping")
        self._config = config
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
        self._responses = ResponsesAdapter(config, copy.deepcopy(response_format))

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        payload = self._responses.payload(messages, tools)
        started = time.monotonic()
        for attempt in range(self._config.max_retries + 1):
            try:
                response = self._client.responses.create(**self._request_options(payload))
                return self._responses.normalize(response, time.monotonic() - started)
            except ModelError as exc:
                if not exc.retryable or attempt == self._config.max_retries:
                    raise
                self._backoff(attempt)
            except (
                openai.APIConnectionError,
                openai.APITimeoutError,
                openai.RateLimitError,
                openai.InternalServerError,
            ) as exc:
                if attempt == self._config.max_retries:
                    raise ModelError(str(exc), retryable=True) from exc
                self._backoff(attempt)
            except openai.APIError as exc:
                raise ModelError(str(exc), retryable=False) from exc
        raise ModelError("max_retries must be nonnegative")

    def _request_options(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Payload plus a per-request `timeout` when an ambient deadline clips it.

        timeout = min(provider timeout_s, deadline request cap, remaining phase time). Raises
        DeadlineExceeded (a ModelError) when no time remains. Without a deadline scope, or when
        the provider timeout is already the smallest, the SDK client's own timeout applies.
        """
        timeout = effective_timeout(self._config.timeout_s)
        if timeout is None or timeout >= self._config.timeout_s:
            return payload
        return {**payload, "timeout": timeout}

    def _backoff(self, attempt: int) -> None:
        delay = 2.0**attempt
        deadline = current_deadline()
        if deadline is not None:
            remaining = deadline.remaining()
            if remaining is not None and remaining <= delay:
                raise DeadlineExceeded(f"{deadline.label} deadline leaves no time to retry")
        self._sleep(delay)
