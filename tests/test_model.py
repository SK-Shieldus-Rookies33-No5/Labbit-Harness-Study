"""Model client construction and scripted-client contract tests."""

from __future__ import annotations

import secrets
from unittest.mock import patch

import pytest

from base_harness.config import ModelConfig
from base_harness.errors import ModelError
from base_harness.model import OpenAICompatClient, ScriptedClient
from base_harness.protocols import ModelClient
from base_harness.types import FinishReason, Message, ModelResponse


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
