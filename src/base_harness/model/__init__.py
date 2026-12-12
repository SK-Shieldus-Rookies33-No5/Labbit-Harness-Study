"""실제 API와 오프라인 실행용 모델 클라이언트를 공개한다."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any

from base_harness.config import ModelConfig

from .anthropic import AnthropicClient
from .claude_cli import ClaudeCliClient
from .failover import FailoverModelClient, ModelFailover, provider_label
from .openai_compat import OpenAICompatClient
from .scripted import ScriptedClient

__all__ = [
    "AnthropicClient",
    "ClaudeCliClient",
    "FailoverModelClient",
    "OpenAICompatClient",
    "ScriptedClient",
    "build_model_client",
]

# A response_format hint, or a function choosing one per provider of a failover chain.
ResponseFormat = Mapping[str, Any] | Callable[[ModelConfig], Mapping[str, Any] | None]


def build_model_client(
    config: ModelConfig,
    *,
    response_format: ResponseFormat | None = None,
    capture_transport: bool = False,
    role: str = "",
    on_failover: Callable[[ModelFailover], None] | None = None,
) -> AnthropicClient | ClaudeCliClient | OpenAICompatClient | FailoverModelClient:
    """Create the real client for `config.api_format`.

    With `config.fallbacks` the result is a `FailoverModelClient` over the primary and its
    fallbacks (each built the same way); without them it is the plain client, unchanged.
    `role` and `on_failover` only label and report a chain's provider switches.
    """
    if config.fallbacks:
        members = (replace(config, fallbacks=()), *config.fallbacks)
        return FailoverModelClient(
            [
                build_model_client(
                    member, response_format=response_format, capture_transport=capture_transport
                )
                for member in members
            ],
            [provider_label(member) for member in members],
            role=role,
            cooldown_s=config.failover_cooldown_s,
            on_failover=on_failover,
        )
    if callable(response_format):
        response_format = response_format(config)
    if config.api_format == "claude_cli":
        # response_format is a hint callers must not rely on; the CLI bridge has no use for it.
        return ClaudeCliClient(config, capture_transport=capture_transport)
    kwargs: dict[str, Any] = {"capture_transport": capture_transport}
    if response_format is not None:
        kwargs["response_format"] = response_format
    if config.api_format == "anthropic":
        return AnthropicClient(config, **kwargs)
    return OpenAICompatClient(config, **kwargs)
