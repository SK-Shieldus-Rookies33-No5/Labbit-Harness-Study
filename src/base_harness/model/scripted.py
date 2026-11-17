"""미리 준비한 응답을 순서대로 제공하는 오프라인 모델 클라이언트."""

from __future__ import annotations

from collections.abc import Sequence
from threading import Lock
from typing import Any

from base_harness.errors import ModelError
from base_harness.types import Message, ModelResponse


class ScriptedClient:
    """호출 입력을 기록하고 응답 또는 예외를 한 번씩 소비한다."""

    def __init__(self, responses: Sequence[ModelResponse | Exception]) -> None:
        self._responses = iter(responses)
        self.calls: list[tuple[list[Message], list[dict[str, Any]]]] = []
        self._lock = Lock()

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        with self._lock:
            self.calls.append((list(messages), list(tools)))
            try:
                response = next(self._responses)
            except StopIteration:
                raise ModelError("Scripted responses exhausted") from None
        if isinstance(response, Exception):
            raise response
        return response
