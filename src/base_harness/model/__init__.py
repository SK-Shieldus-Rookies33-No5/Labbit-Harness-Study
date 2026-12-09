"""실제 API와 오프라인 실행용 모델 클라이언트를 공개한다."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from base_harness.config import ModelConfig

from .anthropic import AnthropicClient
from .claude_cli import ClaudeCliClient
from .openai_compat import OpenAICompatClient
from .scripted import ScriptedClient

__all__ = [
    "AnthropicClient",
    "ClaudeCliClient",
    "OpenAICompatClient",
    "ScriptedClient",
    "build_model_client",
]


def build_model_client(
    config: ModelConfig,
    *,
    response_format: Mapping[str, Any] | None = None,
    capture_transport: bool = False,
) -> AnthropicClient | ClaudeCliClient | OpenAICompatClient:
    """Create the real client for `config.api_format`."""
    if config.api_format == "claude_cli":
        # response_format is a hint callers must not rely on; the CLI bridge has no use for it.
        return ClaudeCliClient(config, capture_transport=capture_transport)
    kwargs: dict[str, Any] = {"capture_transport": capture_transport}
    if response_format is not None:
        kwargs["response_format"] = response_format
    if config.api_format == "anthropic":
        return AnthropicClient(config, **kwargs)
    return OpenAICompatClient(config, **kwargs)
