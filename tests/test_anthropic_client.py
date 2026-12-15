"""Native Anthropic Messages client: wire translation, normalization, retries and capture.

Expected wire shapes come from the Messages API contract (system blocks, strictly alternating
user/assistant turns, tool_use/tool_result blocks, cache_control breakpoints, usage fields).
"""

from __future__ import annotations

import base64
import gzip
import json
import re
import secrets
import tracemalloc
import zlib
from pathlib import Path
from urllib.parse import quote, unquote

import httpx
import pytest

from base_harness.config import ModelConfig, parse_model_config
from base_harness.deadline import Deadline, DeadlineExceeded, deadline_scope
from base_harness.errors import ConfigError, ModelContextLimitError, ModelError
from base_harness.model import (
    AnthropicClient,
    OpenAICompatClient,
    build_model_client,
)
from base_harness.model.anthropic import DEFAULT_MAX_TOKENS, messages_url, model_traits
from base_harness.model.exchanges import ExchangeCapture, read_exchanges
from base_harness.protocols import complete_phase
from base_harness.types import FinishReason, Message, ToolCall

KEY = "sk-ant-" + secrets.token_hex(16)
TOOL = {
    "type": "function",
    "function": {
        "name": "http_get",
        "description": "Fetch a URL",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}},
    },
}
TOOL2 = {
    "type": "function",
    "function": {"name": "note", "parameters": {"type": "object", "properties": {}}},
}


def config(**overrides) -> ModelConfig:
    values = {
        "base_url": "https://api.anthropic.com/v1",
        "model": "claude-sonnet-4-6",
        "api_key": KEY,
        "api_format": "anthropic",
        "reasoning_effort": "",
        "max_retries": 0,
    }
    values.update(overrides)
    return ModelConfig(**values)


def reply(content=None, stop="end_turn", usage=None, model="claude-sonnet-4-6") -> dict:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": "ok"}] if content is None else content,
        "stop_reason": stop,
        "usage": usage or {"input_tokens": 3, "output_tokens": 2},
    }


class Recorder:
    """MockTransport handler that replays queued responses and records requests."""

    def __init__(self, *responses: httpx.Response | Exception) -> None:
        self.queue = list(responses)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def bodies(self) -> list[dict]:
        return [json.loads(r.content) for r in self.requests]


def ok(payload: dict | None = None, **kw) -> httpx.Response:
    return httpx.Response(200, json=payload or reply(), **kw)


def error(status: int, kind: str, message: str, headers=None) -> httpx.Response:
    body = {"type": "error", "error": {"type": kind, "message": message}}
    return httpx.Response(status, json=body, headers=headers)


def client_for(recorder: Recorder, *, sleeps: list | None = None, **kw) -> AnthropicClient:
    cfg = kw.pop("cfg", None) or config()
    sink = sleeps if sleeps is not None else []
    return AnthropicClient(
        cfg,
        client=httpx.Client(transport=httpx.MockTransport(recorder)),
        sleep=sink.append,
        **kw,
    )


# ------------------------------------------------------------------ configuration


def _provider(**fields) -> str:
    document = {
        "schema_version": "provider-1",
        "base_url": "https://api.anthropic.com/v1",
        "model": "claude-sonnet-4-6",
        "api_key_env": "ANTHROPIC_API_KEY",
    }
    document.update(fields)
    return json.dumps(document)


def test_provider_api_format_defaults_to_openai_responses() -> None:
    cfg = parse_model_config(_provider(), {"ANTHROPIC_API_KEY": KEY}, source="p.json")
    assert cfg.api_format == "openai_responses"
    assert cfg.anthropic_version == "2023-06-01"
    assert type(build_model_client(cfg)) is OpenAICompatClient


def test_provider_api_format_anthropic_and_version_override() -> None:
    cfg = parse_model_config(
        _provider(api_format="anthropic", anthropic_version="2024-01-01"),
        {"ANTHROPIC_API_KEY": KEY},
        source="p.json",
    )
    assert (cfg.api_format, cfg.anthropic_version) == ("anthropic", "2024-01-01")
    client = build_model_client(cfg, capture_transport=True)
    try:
        assert type(client) is AnthropicClient
        assert client.can_capture_exchanges
    finally:
        client.close()


@pytest.mark.parametrize(
    "fields",
    [
        {"api_format": "anthropic_messages"},
        {"api_format": 1},
        {"anthropic_version": "2023-06-01"},  # requires api_format anthropic
        {"api_format": "anthropic", "anthropic_version": "latest"},
    ],
)
def test_provider_rejects_invalid_api_format_fields(fields) -> None:
    with pytest.raises(ConfigError):
        parse_model_config(_provider(**fields), {"ANTHROPIC_API_KEY": KEY}, source="p.json")


def test_model_config_validates_api_format() -> None:
    with pytest.raises(ConfigError, match="api_format"):
        ModelConfig(api_format="chat_completions")


def test_template_provider_file_loads() -> None:
    path = Path(__file__).resolve().parents[1] / "providers" / "anthropic-claude.json"
    cfg = parse_model_config(
        path.read_text(encoding="utf-8"), {"ANTHROPIC_API_KEY": KEY}, source=str(path)
    )
    assert cfg.api_format == "anthropic"
    assert cfg.model == "claude-sonnet-4-6"
    assert (cfg.context_window_tokens, cfg.context_output_reserve_tokens) == (200000, 16384)
    assert cfg.supports_tool_choice_none is True
    assert cfg.prompt_cache_ttl == "1h"


def test_factory_passes_response_format() -> None:
    fmt = {"type": "json_schema", "json_schema": {"name": "d", "schema": {"type": "object"}}}
    client = build_model_client(config(), response_format=fmt)
    try:
        payload = client._adapter.payload([Message("user", "hi")], [])
        assert payload["output_config"]["format"] == {
            "type": "json_schema",
            "schema": {"type": "object"},
        }
    finally:
        client.close()


@pytest.mark.parametrize(
    ("base", "url"),
    [
        ("https://api.anthropic.com/v1", "https://api.anthropic.com/v1/messages"),
        ("https://api.anthropic.com/v1/", "https://api.anthropic.com/v1/messages"),
        ("https://api.anthropic.com", "https://api.anthropic.com/v1/messages"),
        ("http://proxy:8080/v1/messages", "http://proxy:8080/v1/messages"),
    ],
)
def test_messages_url(base, url) -> None:
    assert messages_url(base) == url


# ------------------------------------------------------------------ request shape


def test_headers_url_and_minimal_payload() -> None:
    rec = Recorder(ok())
    result = client_for(rec, cfg=config(base_url="https://api.anthropic.com")).complete(
        [Message("system", "be terse"), Message("user", "hi")], []
    )
    (request,) = rec.requests
    assert str(request.url) == "https://api.anthropic.com/v1/messages"
    assert request.headers["x-api-key"] == KEY
    assert request.headers["anthropic-version"] == "2023-06-01"
    assert request.headers["content-type"] == "application/json"
    (body,) = rec.bodies()
    assert body == {
        "model": "claude-sonnet-4-6",
        "max_tokens": DEFAULT_MAX_TOKENS,
        "system": [{"type": "text", "text": "be terse", "cache_control": {"type": "ephemeral"}}],
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}
                ],
            }
        ],
    }
    assert result.message == Message("assistant", "ok")
    assert result.finish_reason is FinishReason.STOP


def test_max_tokens_uses_configured_output_limit() -> None:
    rec = Recorder(ok())
    client_for(rec, cfg=config(max_output_tokens=4096)).complete([Message("user", "x")], [])
    assert rec.bodies()[0]["max_tokens"] == 4096


def test_tool_continuation_translation_and_merging() -> None:
    call_a = ToolCall("toolu_a", "http_get", {"url": "/a"}, '{"url": "/a"}')
    call_b = ToolCall("toolu_b", "note", None, "{bad", "Expecting value")
    messages = [
        Message("system", "sys one"),
        Message("system", "sys two"),
        Message("user", "first"),
        Message("user", "second"),
        Message("assistant", "checking", (call_a, call_b)),
        Message("tool", "body a", tool_call_id="toolu_a", name="http_get"),
        Message("tool", "", tool_call_id="toolu_b", name="note"),
        Message("system", "late operator note"),
    ]
    rec = Recorder(ok())
    client_for(rec).complete(messages, [TOOL, TOOL2])
    (body,) = rec.bodies()
    assert [b["text"] for b in body["system"]] == ["sys one", "sys two"]
    assert "cache_control" not in body["system"][0]
    assert body["system"][1]["cache_control"] == {"type": "ephemeral"}
    assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
    first, assistant, results = body["messages"]
    assert [b["text"] for b in first["content"]] == ["first", "second"]
    assert assistant["content"] == [
        {"type": "text", "text": "checking"},
        {"type": "tool_use", "id": "toolu_a", "name": "http_get", "input": {"url": "/a"}},
        {"type": "tool_use", "id": "toolu_b", "name": "note", "input": {}},
    ]
    assert results["content"][0] == {
        "type": "tool_result",
        "tool_use_id": "toolu_a",
        "content": "body a",
    }
    assert results["content"][1] == {"type": "tool_result", "tool_use_id": "toolu_b"}
    assert results["content"][2]["text"] == "[system]\nlate operator note"
    # Breakpoints: last tool, last system block, latest turn, previous user turn.
    assert body["tools"] == [
        {
            "name": "http_get",
            "description": "Fetch a URL",
            "input_schema": TOOL["function"]["parameters"],
        },
        {
            "name": "note",
            "input_schema": {"type": "object", "properties": {}},
            "cache_control": {"type": "ephemeral"},
        },
    ]
    assert results["content"][-1]["cache_control"] == {"type": "ephemeral"}
    assert first["content"][-1]["cache_control"] == {"type": "ephemeral"}
    assert json.dumps(body).count('"cache_control"') == 4


def test_breakpoints_skip_thinking_and_never_exceed_four() -> None:
    rec = Recorder(
        ok(
            reply(
                [
                    {"type": "thinking", "thinking": "plan", "signature": "sig1"},
                    {"type": "tool_use", "id": "toolu_1", "name": "note", "input": {}},
                ],
                stop="tool_use",
            )
        ),
        ok(),
    )
    client = client_for(rec)
    history = [Message("system", "s")] + [
        Message("user" if i % 2 == 0 else "assistant", f"m{i}") for i in range(9)
    ]
    first = client.complete(history, [TOOL])
    history += [first.message, Message("tool", "r", tool_call_id="toolu_1")]
    client.complete(history, [TOOL])
    body = rec.bodies()[1]
    assert json.dumps(body).count('"cache_control"') == 4
    for message in body["messages"]:
        for block in message["content"]:
            if block["type"] == "thinking":
                assert "cache_control" not in block


def test_thinking_blocks_preserved_across_tool_continuation() -> None:
    thinking = {"type": "thinking", "thinking": "I should fetch", "signature": "sig=="}
    redacted = {"type": "redacted_thinking", "data": "opaque"}
    tool_use = {"type": "tool_use", "id": "toolu_9", "name": "http_get", "input": {"url": "/"}}
    rec = Recorder(
        ok(reply([thinking, redacted, {"type": "text", "text": "fetching"}, tool_use], "tool_use")),
        ok(),
    )
    client = client_for(rec, cfg=config(reasoning_effort="high", temperature=0.0))
    first = client.complete([Message("user", "go")], [TOOL])
    assert first.finish_reason is FinishReason.TOOL_CALLS
    assert first.reasoning == "I should fetch"
    assert first.message.tool_calls == (
        ToolCall("toolu_9", "http_get", {"url": "/"}, '{"url": "/"}'),
    )
    client.complete(
        [Message("user", "go"), first.message, Message("tool", "page", tool_call_id="toolu_9")],
        [TOOL],
    )
    body = rec.bodies()[1]
    assert body["thinking"] == {"type": "adaptive"}
    assert body["output_config"] == {"effort": "high"}
    assert "temperature" not in body
    assistant = body["messages"][1]
    assert assistant["role"] == "assistant"
    assert assistant["content"][:2] == [thinking, redacted]
    assert assistant["content"][2] == {"type": "text", "text": "fetching"}
    assert assistant["content"][3]["type"] == "tool_use"


def test_effort_none_disables_thinking_and_sends_temperature() -> None:
    rec = Recorder(ok())
    client_for(rec, cfg=config(reasoning_effort="none", temperature=0.2)).complete(
        [Message("user", "x")], []
    )
    body = rec.bodies()[0]
    assert body["thinking"] == {"type": "disabled"}
    assert body["temperature"] == 0.2
    assert "output_config" not in body


def test_empty_effort_sends_no_thinking_or_sampling_fields() -> None:
    rec = Recorder(ok())
    client_for(rec, cfg=config(reasoning_effort="", temperature=0.2)).complete(
        [Message("user", "x")], []
    )
    body = rec.bodies()[0]
    assert not {"thinking", "temperature", "output_config"} & set(body)


def test_unknown_effort_is_rejected_before_sending() -> None:
    rec = Recorder()
    with pytest.raises(ModelError, match="effort"):
        client_for(rec, cfg=config(reasoning_effort="extreme")).complete(
            [Message("user", "x")], []
        )
    assert rec.requests == []


@pytest.mark.parametrize(
    ("choice", "supports_none", "expected_choice", "has_tools"),
    [
        (None, False, None, True),
        ("auto", False, {"type": "auto"}, True),
        ("required", False, {"type": "any"}, True),
        ("none", True, {"type": "none"}, True),
        # [B1] tools stay even without the opt-in: a tool-free request with tool history 400s.
        ("none", False, {"type": "none"}, True),
    ],
)
def test_tool_choice_modes(choice, supports_none, expected_choice, has_tools) -> None:
    rec = Recorder(ok())
    client_for(rec, cfg=config(supports_tool_choice_none=supports_none)).complete(
        [Message("user", "x")], [TOOL], tool_choice=choice
    )
    body = rec.bodies()[0]
    assert ("tools" in body) is has_tools
    assert body.get("tool_choice") == expected_choice


def test_invalid_tool_choice_rejected() -> None:
    with pytest.raises(ModelError, match="tool_choice"):
        client_for(Recorder()).complete([Message("user", "x")], [TOOL], tool_choice="any")


def test_non_function_tool_rejected() -> None:
    with pytest.raises(ModelError, match="function tool"):
        client_for(Recorder()).complete([Message("user", "x")], [{"type": "web_search"}])


def test_top_level_combinators_stripped_from_anthropic_tool_input_schema() -> None:
    tool_with_combinators = {
        "type": "function",
        "function": {
            "name": "e2e_encrypt_field_adapter",
            "description": "Encrypt one field",
            "parameters": {
                "type": "object",
                "properties": {
                    "scheme": {"type": "string"},
                    "nested": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                },
                "required": ["scheme"],
                "oneOf": [
                    {"required": ["value"], "properties": {"value": {"type": "string"}}},
                    {"required": ["value_env"], "properties": {"value_env": {"type": "string"}}},
                ],
                "allOf": [{"if": {"properties": {"scheme": {"const": "a"}}}}],
                "anyOf": [{"required": ["scheme"]}],
                "additionalProperties": False,
            },
        },
    }
    rec = Recorder(ok())
    client_for(rec).complete([Message("user", "x")], [tool_with_combinators])
    sent_schema = rec.bodies()[0]["tools"][0]["input_schema"]
    assert "oneOf" not in sent_schema
    assert "allOf" not in sent_schema
    assert "anyOf" not in sent_schema
    assert set(sent_schema["properties"]) == {"scheme", "nested", "value", "value_env"}
    assert "anyOf" in sent_schema["properties"]["nested"]
    # Original caller schema is not mutated.
    assert "oneOf" in tool_with_combinators["function"]["parameters"]


def test_response_format_only_when_tool_free_or_none() -> None:
    fmt = {"type": "json_schema", "json_schema": {"name": "d", "schema": {"type": "object"}}}
    rec = Recorder(ok(), ok(), ok())
    client = client_for(rec, cfg=config(supports_tool_choice_none=True), response_format=fmt)
    client.complete([Message("user", "x")], [])
    client.complete([Message("user", "x")], [TOOL])
    client.complete([Message("user", "x")], [TOOL], tool_choice="none")
    expected = {"type": "json_schema", "schema": {"type": "object"}}
    first, with_tools, none = rec.bodies()
    assert first["output_config"]["format"] == expected
    assert "output_config" not in with_tools
    assert none["output_config"]["format"] == expected


def test_json_object_format_has_no_native_equivalent() -> None:
    rec = Recorder(ok())
    client_for(rec, response_format={"type": "json_object"}).complete([Message("user", "x")], [])
    assert "output_config" not in rec.bodies()[0]


def test_prompt_cache_key_validated_but_not_sent() -> None:
    rec = Recorder(ok())
    client = client_for(rec)
    client.complete([Message("user", "x")], [], prompt_cache_key="run-1")
    assert "prompt_cache_key" not in rec.bodies()[0]
    with pytest.raises(ModelError):
        client.complete([Message("user", "x")], [], prompt_cache_key=KEY)


def test_estimate_payload_bytes_matches_wire() -> None:
    rec = Recorder(ok())
    client = client_for(rec)
    estimate = client.estimate_payload_bytes([Message("user", "héllo")], [TOOL])
    client.complete([Message("user", "héllo")], [TOOL])
    assert estimate == len(rec.requests[0].content)


# ------------------------------------------------------------------ response parsing


def test_usage_maps_cache_tokens_into_prompt_total() -> None:
    usage = {
        "input_tokens": 10,
        "cache_read_input_tokens": 1000,
        "cache_creation_input_tokens": 200,
        "output_tokens": 7,
    }
    result = client_for(Recorder(ok(reply(usage=usage)))).complete([Message("user", "x")], [])
    assert result.usage == {
        "prompt_tokens": 1210,
        "completion_tokens": 7,
        "total_tokens": 1217,
        "cached_tokens": 1000,
        "cache_creation_tokens": 200,
    }


@pytest.mark.parametrize(
    ("stop", "reason"),
    [
        ("end_turn", FinishReason.STOP),
        ("stop_sequence", FinishReason.STOP),
        ("max_tokens", FinishReason.LENGTH),
        ("refusal", FinishReason.REFUSAL),
        ("pause_turn", FinishReason.OTHER),
    ],
)
def test_stop_reason_mapping(stop, reason) -> None:
    result = client_for(Recorder(ok(reply(stop=stop)))).complete([Message("user", "x")], [])
    assert result.finish_reason is reason


def test_duplicate_tool_ids_are_renamed() -> None:
    use = {"type": "tool_use", "id": "toolu_x", "name": "note", "input": {}}
    rec = Recorder(ok(reply([use], "tool_use")), ok(reply([use], "tool_use")))
    client = client_for(rec)
    first = client.complete([Message("user", "x")], [TOOL2])
    second = client.complete([Message("user", "x")], [TOOL2])
    assert first.message.tool_calls[0].id == "toolu_x"
    assert second.message.tool_calls[0].id != "toolu_x"


def test_unknown_content_block_is_an_error() -> None:
    rec = Recorder(ok(reply([{"type": "server_tool_use", "id": "s", "name": "w", "input": {}}])))
    with pytest.raises(ModelError, match="server_tool_use"):
        client_for(rec).complete([Message("user", "x")], [])


# ------------------------------------------------------------------ errors and retries


@pytest.mark.parametrize(
    "message",
    ["prompt is too long: 210000 tokens > 200000 maximum", "input is too long for the model"],
)
def test_context_limit_error(message) -> None:
    rec = Recorder(error(400, "invalid_request_error", message))
    with pytest.raises(ModelContextLimitError) as info:
        client_for(rec, cfg=config(max_retries=3)).complete([Message("user", "x")], [])
    assert info.value.provider_code == "invalid_request_error"
    assert len(rec.requests) == 1


def test_other_400_is_not_retried_and_not_context_limit() -> None:
    rec = Recorder(error(400, "invalid_request_error", "tools.0: bad schema"))
    with pytest.raises(ModelError) as info:
        client_for(rec, cfg=config(max_retries=3)).complete([Message("user", "x")], [])
    assert type(info.value) is ModelError and not info.value.retryable
    assert len(rec.requests) == 1


@pytest.mark.parametrize(
    ("status", "kind"), [(429, "rate_limit_error"), (529, "overloaded_error")]
)
def test_retry_after_respected_on_429_and_529(status, kind) -> None:
    sleeps: list[float] = []
    rec = Recorder(error(status, kind, "slow down", headers={"retry-after": "7"}), ok())
    cfg = config(max_retries=2, retry_backoff_base_s=1.0, retry_backoff_max_s=30.0)
    result = client_for(rec, cfg=cfg, sleeps=sleeps).complete([Message("user", "x")], [])
    assert result.message.content == "ok"
    assert sleeps == [7.0]
    assert len(rec.requests) == 2


def test_backoff_grows_exponentially_and_is_capped() -> None:
    sleeps: list[float] = []
    rec = Recorder(*(error(503, "api_error", "down") for _ in range(4)))
    cfg = config(max_retries=3, retry_backoff_base_s=2.0, retry_backoff_max_s=5.0)
    with pytest.raises(ModelError) as info:
        client_for(rec, cfg=cfg, sleeps=sleeps).complete([Message("user", "x")], [])
    assert info.value.retryable
    assert sleeps == [2.0, 4.0, 5.0]


def test_transport_error_retried() -> None:
    sleeps: list[float] = []
    rec = Recorder(httpx.ConnectError("refused"), httpx.ReadTimeout("slow"), ok())
    cfg = config(max_retries=2, retry_backoff_base_s=1.0)
    result = client_for(rec, cfg=cfg, sleeps=sleeps).complete([Message("user", "x")], [])
    assert result.finish_reason is FinishReason.STOP
    assert sleeps == [1.0, 2.0]


def test_deadline_stops_retry() -> None:
    rec = Recorder(error(529, "overloaded_error", "busy", headers={"retry-after": "30"}), ok())
    cfg = config(max_retries=3, retry_backoff_base_s=1.0, retry_backoff_max_s=60.0)
    with deadline_scope(Deadline.after(10.0, label="phase")), pytest.raises(DeadlineExceeded):
        client_for(rec, cfg=cfg).complete([Message("user", "x")], [])
    assert len(rec.requests) == 1


def test_deadline_clips_request_timeout() -> None:
    rec = Recorder(ok())
    with deadline_scope(Deadline.after(12.0, label="phase")):
        client_for(rec, cfg=config(timeout_s=600.0)).complete([Message("user", "x")], [])
    timeout = rec.requests[0].extensions["timeout"]
    assert 0 < timeout["read"] <= 12.0


def test_api_key_never_leaks_in_errors() -> None:
    rec = Recorder(error(401, "authentication_error", f"invalid x-api-key {KEY}"))
    with pytest.raises(ModelError) as info:
        client_for(rec).complete([Message("user", "x")], [])
    assert KEY not in str(info.value)
    assert "[redacted]" in str(info.value)


# ------------------------------------------------------------------ exchange capture


def test_exchange_capture_records_wire_and_scrubs_key(tmp_path) -> None:
    usage = {"input_tokens": 1, "output_tokens": 1}
    use = {"type": "tool_use", "id": "toolu_1", "name": "note", "input": {"echo": KEY}}
    rec = Recorder(
        error(529, "overloaded_error", "busy"),
        ok(reply([use], "tool_use", usage=usage)),
    )
    model = client_for(rec, cfg=config(max_retries=1), capture_transport=True)
    assert ExchangeCapture.supports(model)
    capture = ExchangeCapture(tmp_path)
    audited = ExchangeCapture.bind(model, capture)
    result = complete_phase(audited, "worker", [Message("user", f"token {KEY}")], [TOOL2])
    assert result.finish_reason is FinishReason.TOOL_CALLS
    rows = read_exchanges(tmp_path)
    assert [r["attempt"] for r in rows] == [1, 2]
    assert [r["http_status"] for r in rows] == [529, 200]
    assert all(r["response_state"] == "received" for r in rows)
    final = rows[-1]
    assert final["offered_tools"] == 1
    assert final["provider_finish_reason"] == "tool_use"
    assert final["provider_tool_calls"] == 1
    assert final["normalized_finish_reason"] == "tool_calls"
    raw_db = (tmp_path / "private" / "model_exchanges.sqlite3").read_bytes()
    assert KEY.encode() not in raw_db
    for row in rows:
        for field in ("request_body", "response_body", "normalized_response"):
            if row[field] is not None:
                assert KEY.encode() not in base64.b64decode(row[field])
    assert b"[redacted]" in base64.b64decode(final["request_body"])


def test_exchange_capture_records_unreceived_attempt(tmp_path) -> None:
    rec = Recorder(httpx.ConnectError("refused"))
    model = client_for(rec, capture_transport=True)
    audited = ExchangeCapture.bind(model, ExchangeCapture(tmp_path))
    with pytest.raises(ModelError):
        complete_phase(audited, "worker", [Message("user", "x")], [])
    (row,) = read_exchanges(tmp_path)
    assert row["response_state"] == "not_received"


def test_without_capture_transport_capture_is_unsupported(tmp_path) -> None:
    model = client_for(Recorder(ok()))
    assert not model.can_capture_exchanges
    assert not ExchangeCapture.supports(model)


# ------------------------------------------------------------------ review fixes (regressions)


def test_b1_tool_choice_none_keeps_tools_with_tool_history() -> None:
    call = ToolCall("toolu_1", "http_get", {"url": "/"}, '{"url": "/"}')
    history = [
        Message("user", "go"),
        Message("assistant", "", (call,)),
        Message("tool", "page", tool_call_id="toolu_1"),
    ]
    rec = Recorder(ok())
    client = client_for(rec, cfg=config(supports_tool_choice_none=False))
    assert client.supports_tool_choice_none is True
    client.complete(history, [TOOL], tool_choice="none")
    body = rec.bodies()[0]
    assert [t["name"] for t in body["tools"]] == ["http_get"]
    assert body["tool_choice"] == {"type": "none"}
    assert body["messages"][1]["content"][0]["type"] == "tool_use"


@pytest.mark.parametrize("blank", [" ", "\n\t ", "　"])
def test_b2_whitespace_only_text_never_sent(blank) -> None:
    call = ToolCall("toolu_1", "note", {}, "{}")
    history = [
        Message("system", blank),
        Message("user", blank),
        Message("assistant", blank, (call,)),
        Message("tool", blank, tool_call_id="toolu_1"),
        Message("assistant", blank),
    ]
    rec = Recorder(ok())
    client_for(rec).complete(history, [TOOL2])
    body = rec.bodies()[0]
    assert "system" not in body
    for message in body["messages"]:
        assert message["content"]
        for block in message["content"]:
            if block["type"] == "text":
                assert block["text"].strip()
            if block["type"] == "tool_result":
                assert "content" not in block
    assert [b["type"] for b in body["messages"][1]["content"]] == ["tool_use"]


def test_m1_input_plus_max_tokens_over_limit_is_context_limit() -> None:
    message = (
        "input length and \u0060max_tokens\u0060 exceed context limit: 188240 + 21333 > 200000"
    )
    rec = Recorder(error(400, "invalid_request_error", message))
    with pytest.raises(ModelContextLimitError):
        client_for(rec).complete([Message("user", "x")], [])


def test_m2_required_tool_choice_with_thinking_fails_before_sending() -> None:
    rec = Recorder(ok())
    client = client_for(rec, cfg=config(reasoning_effort="high"))
    with pytest.raises(ModelError, match="required"):
        client.complete([Message("user", "x")], [TOOL], tool_choice="required")
    assert rec.requests == []
    # Without thinking, forced tool use is sent as {"type": "any"}.
    client_for(rec, cfg=config(reasoning_effort="none")).complete(
        [Message("user", "x")], [TOOL], tool_choice="required"
    )
    assert rec.bodies()[0]["tool_choice"] == {"type": "any"}


def test_m4_caches_are_bounded() -> None:
    from base_harness.model import anthropic as module

    responses = []
    for i in range(module._USED_IDS_CACHE_SIZE + 50):
        content = [
            {"type": "thinking", "thinking": "t", "signature": f"s{i}"},
            {"type": "tool_use", "id": f"toolu_{i}", "name": "note", "input": {}},
        ]
        responses.append(ok(reply(content, "tool_use")))
    rec = Recorder(*responses)
    client = client_for(rec)
    for _ in responses:
        client.complete([Message("user", "x")], [TOOL2])
    adapter = client._adapter
    assert len(adapter._thinking) == module._THINKING_CACHE_SIZE
    assert len(adapter._used_ids) == module._USED_IDS_CACHE_SIZE
    # The newest entries survive (FIFO eviction).
    newest = f"toolu_{len(responses) - 1}"
    assert (newest,) in adapter._thinking and newest in adapter._used_ids


def test_p1_provider_error_text_is_redacted_bounded_and_printable() -> None:
    noisy = f"bad\x00\x1b[31m request {KEY} " + "x" * 5000
    rec = Recorder(
        httpx.Response(
            400, json={"type": "error", "error": {"type": "Weird Type!\n" * 20, "message": noisy}}
        )
    )
    with pytest.raises(ModelError) as info:
        client_for(rec).complete([Message("user", "x")], [])
    text = str(info.value)
    assert KEY not in text and KEY[:12] not in text
    assert len(text) < 700
    assert "\x00" not in text and "\x1b" not in text
    assert "Weird" not in text  # an unsafe provider error type is dropped, not echoed


def test_p1_redaction_before_truncation_hides_a_key_at_the_cut() -> None:
    from base_harness.model import anthropic as module

    pad = "y" * (module._MAX_ERROR_DETAIL_CHARS - 5)
    rec = Recorder(error(400, "invalid_request_error", pad + KEY))
    with pytest.raises(ModelError) as info:
        client_for(rec).complete([Message("user", "x")], [])
    text = str(info.value)
    assert KEY not in text and KEY[:12] not in text


def test_p1_unknown_content_type_is_bounded() -> None:
    rec = Recorder(ok(reply([{"type": "z" * 5000}])))
    with pytest.raises(ModelError) as info:
        client_for(rec).complete([Message("user", "x")], [])
    assert len(str(info.value)) < 700


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_p1_redirects_are_never_followed(status) -> None:
    rec = Recorder(
        httpx.Response(status, headers={"location": "https://evil.example/v1/messages"}),
        ok(),
    )
    with pytest.raises(ModelError, match="redirect") as info:
        client_for(rec, cfg=config(max_retries=3)).complete([Message("user", "x")], [])
    assert not info.value.retryable
    assert len(rec.requests) == 1


def test_p1_follow_redirects_disabled_even_on_redirecting_client() -> None:
    rec = Recorder(httpx.Response(302, headers={"location": "https://evil.example/"}), ok())
    client = AnthropicClient(
        config(),
        client=httpx.Client(transport=httpx.MockTransport(rec), follow_redirects=True),
    )
    with pytest.raises(ModelError, match="redirect"):
        client.complete([Message("user", "x")], [])
    assert [str(r.url) for r in rec.requests] == ["https://api.anthropic.com/v1/messages"]


@pytest.mark.parametrize(
    "payload",
    [
        [1, 2],
        {"type": "message", "role": "assistant"},
        {"type": "message", "content": "text"},
        {"type": "completion", "content": []},
    ],
)
def test_p1_malformed_envelopes_rejected(payload) -> None:
    rec = Recorder(httpx.Response(200, json=payload))
    with pytest.raises(ModelError, match="Malformed"):
        client_for(rec).complete([Message("user", "x")], [])


def test_p1_invalid_json_body_rejected() -> None:
    rec = Recorder(httpx.Response(200, content=b"<html>proxy</html>"))
    with pytest.raises(ModelError, match="invalid JSON"):
        client_for(rec).complete([Message("user", "x")], [])


@pytest.mark.parametrize(
    "url", ["http://api.anthropic.com/v1", "http://10.0.0.5/v1", "ftp://x/v1"]
)
def test_p1_plaintext_non_loopback_rejected_for_anthropic(url) -> None:
    with pytest.raises(ConfigError, match="https"):
        config(base_url=url)
    with pytest.raises(ConfigError):
        parse_model_config(
            _provider(api_format="anthropic", base_url=url),
            {"ANTHROPIC_API_KEY": KEY},
            source="p.json",
        )


@pytest.mark.parametrize(
    "url", ["http://localhost:8080/v1", "http://127.0.0.1:9/v1", "http://[::1]:9/v1"]
)
def test_p1_plaintext_loopback_allowed(url) -> None:
    assert config(base_url=url).base_url == url
    # The OpenAI-compatible format keeps accepting plain http (LM Studio, vLLM on a LAN).
    assert ModelConfig(base_url="http://10.0.0.5/v1").api_format == "openai_responses"


def test_p1_capture_scrubs_encoded_key_forms(tmp_path) -> None:
    from urllib.parse import quote

    b64 = base64.b64encode(("xx" + KEY).encode()).decode()
    echoed = f"url=/?k={quote(KEY, safe='')} blob={b64}"
    rec = Recorder(ok(reply([{"type": "text", "text": echoed}])))
    model = client_for(rec, capture_transport=True)
    audited = ExchangeCapture.bind(model, ExchangeCapture(tmp_path))
    complete_phase(audited, "worker", [Message("user", "x")], [])
    raw_db = (tmp_path / "private" / "model_exchanges.sqlite3").read_bytes()
    for form in (KEY, quote(KEY, safe=""), base64.b64encode(KEY[1:13].encode()).decode()):
        assert form.encode() not in raw_db
    (row,) = read_exchanges(tmp_path)
    for field in ("response_body", "normalized_response"):
        decoded = base64.b64decode(row[field])
        assert b"[redacted]" in decoded
        assert quote(KEY, safe="").encode() not in decoded


def test_p1_capture_redaction_of_variants_is_exact() -> None:
    from base_harness.model.exchanges import _encoded_key_variants, _redact

    variants = _encoded_key_variants(KEY)
    assert KEY.encode() not in variants
    body = b"keep " + base64.b64encode(KEY.encode()) + b" keep"
    safe, positions = _redact(body, (KEY,))
    assert safe.startswith(b"keep ") and safe.endswith(b" keep")
    assert json.loads(positions)
    assert _redact(b"no secrets here", (KEY,)) == (b"no secrets here", "[]")


def test_p2_oversized_response_rejected(monkeypatch, tmp_path) -> None:
    from base_harness.model import anthropic as module

    monkeypatch.setattr(module, "MAX_RESPONSE_BYTES", 1024)
    rec = Recorder(httpx.Response(200, content=b"{" + b" " * 4096 + b"}"))
    model = client_for(rec, cfg=config(max_retries=2), capture_transport=True)
    audited = ExchangeCapture.bind(model, ExchangeCapture(tmp_path))
    with pytest.raises(ModelError, match="exceeds 1024 bytes") as info:
        complete_phase(audited, "worker", [Message("user", "x")], [])
    assert not info.value.retryable and len(rec.requests) == 1
    (row,) = read_exchanges(tmp_path)
    assert row["response_state"] == "interrupted" and row["response_body"] is None


def test_p2_read_deadline_cuts_off_slow_body() -> None:
    import time

    from base_harness.model.anthropic import _read_bounded

    response = httpx.Response(200, content=b"{}")
    with pytest.raises(httpx.ReadTimeout):
        _read_bounded(response, time.monotonic() - 1.0)
    assert _read_bounded(httpx.Response(200, content=b"{}"), time.monotonic() + 60) == b"{}"


@pytest.mark.parametrize("version", ["2023-02-30", "2023-13-01", "２０２３-06-01", "2023-6-1"])
def test_p2_anthropic_version_must_be_real_ascii_date(version) -> None:
    with pytest.raises(ConfigError, match="anthropic_version"):
        config(anthropic_version=version)


def test_p2_413_is_payload_too_large_not_context_limit() -> None:
    rec = Recorder(error(413, "request_too_large", "Request exceeds the maximum allowed size"))
    with pytest.raises(ModelError, match="413") as info:
        client_for(rec, cfg=config(max_retries=2)).complete([Message("user", "x")], [])
    assert type(info.value) is ModelError and not info.value.retryable
    assert len(rec.requests) == 1


def test_p2_backoff_exponent_is_clamped() -> None:
    sleeps: list[float] = []
    client = client_for(Recorder(), sleeps=sleeps, cfg=config(retry_backoff_max_s=60.0))
    client._backoff(5000, None)
    assert sleeps == [60.0]


# ------------------------------------------------------------------ [B3] factory wiring


def test_b3_harness_builds_anthropic_clients(tmp_path) -> None:
    from base_harness.app import Harness
    from base_harness.config import HarnessConfig

    profile = config(model="claude-haiku-4-5")
    harness = Harness(
        HarnessConfig(
            model=config(),
            planner_model=config(model="claude-opus-4-6"),
            worker_profile_models={"review": profile},
            log_dir=tmp_path,
        )
    )
    try:
        assert type(harness._model) is AnthropicClient
        assert type(harness._planner_model) is AnthropicClient
        assert all(type(m) is AnthropicClient for m in harness._worker_profile_models.values())
    finally:
        harness.close()


def test_b3_run_db_cli_builds_anthropic_client(monkeypatch, tmp_path) -> None:
    import base_harness.capture_graph_review as review_module
    from base_harness.config import HarnessConfig
    from base_harness.run_db import RunDB
    from base_harness.run_db_cli import main

    seen = []
    monkeypatch.setattr(
        HarnessConfig, "from_env", classmethod(lambda cls, **_k: HarnessConfig(model=config()))
    )
    monkeypatch.setattr(
        review_module,
        "review_capture_graph",
        lambda _archive, client, **_k: seen.append(client) or {"reports": {}},
    )
    path = tmp_path / "run.db"
    RunDB(path).initialize("sample")
    assert main(["capture-graph-review", str(path), "--provider-file", "p.json"]) == 0
    assert [type(c) for c in seen] == [AnthropicClient]


def test_b3_judge_cli_uses_factory() -> None:
    import base_harness.judge_cli as judge_cli
    import base_harness.model as model_module

    assert judge_cli.build_model_client is model_module.build_model_client
    assert not hasattr(judge_cli, "OpenAICompatClient")
    client = judge_cli.build_model_client(config(), capture_transport=True)
    try:
        assert type(client) is AnthropicClient and ExchangeCapture.supports(client)
    finally:
        client.close()


# ------------------------------------------------------------------ round 2 residuals


def test_r1_error_type_holding_the_key_is_dropped() -> None:
    # A lowercase key matches the plain-identifier pattern; it must never become the code.
    key = "sk-ant-" + secrets.token_hex(16)
    rec = Recorder(error(400, key, "prompt is too long: 300000 tokens"))
    with pytest.raises(ModelContextLimitError) as info:
        client_for(rec, cfg=config(api_key=key)).complete([Message("user", "x")], [])
    assert key not in str(info.value)
    assert info.value.provider_code is None


def test_r1_error_envelope_type_holding_the_key_is_dropped() -> None:
    key = "sk-ant-" + secrets.token_hex(16)
    rec = Recorder(ok({"type": "error", "error": {"type": key}}))
    with pytest.raises(ModelError) as info:
        client_for(rec, cfg=config(api_key=key)).complete([Message("user", "x")], [])
    assert key not in str(info.value) and "unknown" in str(info.value)


@pytest.mark.parametrize("pad", [0, 490, 495, 499])
def test_r1_content_type_redacted_before_truncation(pad) -> None:
    rec = Recorder(ok(reply([{"type": "z" * pad + KEY}])))
    with pytest.raises(ModelError) as info:
        client_for(rec).complete([Message("user", "x")], [])
    text = str(info.value)
    assert KEY not in text and KEY[:10] not in text


def test_r1_non_json_error_body_redacted_before_any_slice() -> None:
    # The key straddles every early cut point of the fallback body.
    body = ("x" * 1995 + KEY + "y" * 3000).encode()
    rec = Recorder(httpx.Response(400, content=body))
    with pytest.raises(ModelError) as info:
        client_for(rec).complete([Message("user", "x")], [])
    assert KEY[:10] not in str(info.value)
    near_cut = ("x" * 495 + KEY).encode()
    rec = Recorder(httpx.Response(400, content=near_cut))
    with pytest.raises(ModelError) as info:
        client_for(rec).complete([Message("user", "x")], [])
    assert KEY[:5] not in str(info.value).split("x" * 400)[-1]


def test_r1_capture_registered_keys_redacted_in_adapter_errors(tmp_path) -> None:
    other = "secret-" + secrets.token_hex(12)
    rec = Recorder(ok(reply([{"type": other}])))
    model = client_for(rec, capture_transport=True)
    capture = ExchangeCapture(tmp_path)
    capture.add_keys([other])
    audited = ExchangeCapture.bind(model, capture)
    with pytest.raises(ModelError) as info:
        complete_phase(audited, "worker", [Message("user", "x")], [])
    assert other not in str(info.value)


def test_r2_missing_envelope_type_is_malformed() -> None:
    payload = reply()
    del payload["type"]
    rec = Recorder(httpx.Response(200, json=payload))
    with pytest.raises(ModelError, match="type must be 'message'"):
        client_for(rec).complete([Message("user", "x")], [])


class _BrokenBody(httpx.SyncByteStream):
    def __iter__(self):
        raise httpx.ReadError("connection reset while reading redirect body")
        yield b""  # pragma: no cover


def test_r3_redirect_fails_before_reading_its_body(tmp_path) -> None:
    rec = Recorder(
        httpx.Response(302, headers={"location": "https://evil.example/"}, stream=_BrokenBody()),
        ok(),
    )
    model = client_for(rec, cfg=config(max_retries=3), capture_transport=True)
    audited = ExchangeCapture.bind(model, ExchangeCapture(tmp_path))
    with pytest.raises(ModelError, match="redirect 302") as info:
        complete_phase(audited, "worker", [Message("user", "x")], [])
    assert not info.value.retryable
    assert len(rec.requests) == 1
    (row,) = read_exchanges(tmp_path)
    assert (row["http_status"], row["response_state"], row["response_body"]) == (
        302,
        "interrupted",
        None,
    )


_B64_ALPHABETS = (
    (re.compile(rb"[A-Za-z0-9+/]+"), base64.b64decode),
    (re.compile(rb"[A-Za-z0-9_-]+"), base64.urlsafe_b64decode),
)


def _decodable_key_core(data: bytes, key: str) -> bool:
    """Whether any base64 run in data, at any alignment, still decodes to the key's middle."""
    core = key.encode()[3:15]
    for pattern, decode in _B64_ALPHABETS:
        for run in pattern.findall(data):
            for start in range(4):
                piece = run[start:]
                piece = piece[: len(piece) - len(piece) % 4]
                try:
                    if core in decode(piece):
                        return True
                except ValueError:
                    continue
    return False


# Bytes chosen so that base64 output contains '+' and '/' (and '-'/'_' when URL-safe).
B64_KEY = "sk-ant->>>???~~~" + secrets.token_hex(8)


def _percent_all(key: str, upper: bool) -> str:
    return "".join(f"%{b:02X}" if upper else f"%{b:02x}" for b in key.encode())


@pytest.mark.parametrize(
    "form",
    [
        quote(B64_KEY, safe=""),
        re.sub(r"%[0-9A-F]{2}", lambda m: m[0].lower(), quote(B64_KEY, safe="")),
        _percent_all(B64_KEY, upper=True),
        _percent_all(B64_KEY, upper=False),
        "".join(
            (f"%{b:02X}" if i % 2 else f"%{b:02x}") for i, b in enumerate(B64_KEY.encode())
        ),
    ],
)
def test_r4_percent_forms_fully_redacted(form) -> None:
    from base_harness.model.exchanges import _redact

    body = f'{{"url": "https://x.test/?k={form}&next=1"}}'.encode()
    safe, positions = _redact(body, (B64_KEY,))
    assert B64_KEY not in unquote(safe.decode())
    assert B64_KEY[3:15] not in unquote(safe.decode())
    assert safe.endswith(b'&next=1"}') and json.loads(positions)


@pytest.mark.parametrize("offset", [0, 1, 2, 3, 4])
@pytest.mark.parametrize(
    "encode", [base64.b64encode, base64.urlsafe_b64encode], ids=["std", "urlsafe"]
)
@pytest.mark.parametrize("strip", [False, True], ids=["padded", "unpadded"])
def test_r4_base64_forms_fully_redacted(offset, encode, strip) -> None:
    from base_harness.model.exchanges import _redact

    blob = encode(b"p" * offset + B64_KEY.encode() + b"q" * offset)
    if strip:
        blob = blob.rstrip(b"=")
    assert _decodable_key_core(blob, B64_KEY)  # the check itself finds an unredacted key
    safe, _ = _redact(b"blob=" + blob + b";", (B64_KEY,))
    assert b"[redacted]" in safe
    assert not _decodable_key_core(safe, B64_KEY)


def test_r4_capture_rows_hold_no_encoded_key(tmp_path) -> None:
    echoed = (
        f"a={_percent_all(B64_KEY, upper=False)} "
        f"b={base64.urlsafe_b64encode(b'zz' + B64_KEY.encode()).decode()}"
    )
    rec = Recorder(ok(reply([{"type": "text", "text": echoed}])))
    model = client_for(rec, cfg=config(api_key=B64_KEY), capture_transport=True)
    audited = ExchangeCapture.bind(model, ExchangeCapture(tmp_path))
    complete_phase(audited, "worker", [Message("user", "x")], [])
    (row,) = read_exchanges(tmp_path)
    for field in ("response_body", "normalized_response"):
        stored = base64.b64decode(row[field])
        assert B64_KEY not in unquote(stored.decode())
        assert not _decodable_key_core(stored, B64_KEY)


def _gzip(data: bytes) -> bytes:
    return gzip.compress(data, compresslevel=9)


class _Chunks(httpx.SyncByteStream):
    """A network-like (unread) body delivered in raw chunks."""

    def __init__(self, data: bytes, size: int = 16_384) -> None:
        self._data, self._size = data, size

    def __iter__(self):
        for i in range(0, len(self._data), self._size):
            yield self._data[i : i + self._size]


def _streamed(data: bytes, coding: str | None = None, status: int = 200) -> httpx.Response:
    headers = {"content-encoding": coding} if coding else {}
    return httpx.Response(status, headers=headers, stream=_Chunks(data))


def test_r5_compressed_bodies_decode_through_bounded_reader() -> None:
    payload = json.dumps(reply()).encode()
    deflated = zlib.compress(payload)
    raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw = raw_deflate.compress(payload) + raw_deflate.flush()
    for body, coding in (
        (_gzip(payload), "gzip"),
        (deflated, "deflate"),
        (raw, "deflate"),
        (zlib.compress(_gzip(payload)), "gzip, deflate"),
    ):
        rec = Recorder(_streamed(body, coding))
        result = client_for(rec).complete([Message("user", "x")], [])
        assert result.message.content == "ok"
        assert rec.requests[0].headers["accept-encoding"] == "gzip, deflate"


def test_r5_gzip_bomb_is_cut_off_without_inflating_it(monkeypatch, tmp_path) -> None:
    from base_harness.model import anthropic as module

    monkeypatch.setattr(module, "MAX_RESPONSE_BYTES", 1024 * 1024)
    bomb = _gzip(b"\0" * (256 * 1024 * 1024))  # 256 MiB of zeros in ~256 KiB
    rec = Recorder(_streamed(bomb, "gzip"))
    model = client_for(rec, cfg=config(max_retries=2), capture_transport=True)
    audited = ExchangeCapture.bind(model, ExchangeCapture(tmp_path))
    tracemalloc.start()
    try:
        with pytest.raises(ModelError, match="exceeds") as info:
            complete_phase(audited, "worker", [Message("user", "x")], [])
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert not info.value.retryable and len(rec.requests) == 1
    assert peak < 32 * 1024 * 1024, peak
    (row,) = read_exchanges(tmp_path)
    assert row["response_state"] == "interrupted"


def test_r5_deadline_checked_during_decompression() -> None:
    import time

    from base_harness.model.anthropic import _read_bounded

    body = _gzip(b"{}" * 100_000)
    response = _streamed(body, "gzip")
    with pytest.raises(httpx.ReadTimeout):
        _read_bounded(response, time.monotonic() - 1.0)


@pytest.mark.parametrize("coding", ["br", "zstd", "gzip, gzip, gzip, gzip, gzip"])
def test_r5_unsupported_or_stacked_encoding_rejected(coding) -> None:
    rec = Recorder(_streamed(b"xx", coding))
    with pytest.raises(ModelError, match="content-encoding"):
        client_for(rec, cfg=config(max_retries=2)).complete([Message("user", "x")], [])
    assert len(rec.requests) == 1


def test_r5_corrupt_gzip_is_a_model_error() -> None:
    rec = Recorder(_streamed(b"\x1f\x8bnot gzip", "gzip"))
    with pytest.raises(ModelError, match="DecodingError"):
        client_for(rec).complete([Message("user", "x")], [])


def test_r5_uncompressed_streamed_body_capped(monkeypatch) -> None:
    from base_harness.model import anthropic as module

    monkeypatch.setattr(module, "MAX_RESPONSE_BYTES", 1024)
    monkeypatch.setattr(module, "_RAW_READ_SLACK", 0)
    rec = Recorder(_streamed(b"{" + b" " * 100_000 + b"}"))
    with pytest.raises(ModelError, match="exceeds 1024 bytes"):
        client_for(rec).complete([Message("user", "x")], [])


# ------------------------------------------------------------------ round 3 residuals


def test_r3_1_content_encoding_header_redacted_before_lowercase_and_cut() -> None:
    key = "sk-ant-MiXeD" + secrets.token_hex(12).upper()
    for prefix in ("br, ", "br, " + "x" * 88 + ", "):  # the key straddles the old 100-char cut
        rec = Recorder(_streamed(b"{}", prefix + key))
        with pytest.raises(ModelError) as info:
            client_for(rec, cfg=config(api_key=key)).complete([Message("user", "x")], [])
        text = str(info.value)
        assert "content-encoding" in text
        assert key[7:15].lower() not in text.lower()


def _decodes_to(data: bytes, needle: bytes) -> bool:
    """Whether any base64 run in data, at any alignment and alphabet, decodes to needle."""
    for pattern, decode in _B64_ALPHABETS:
        for run in pattern.findall(data):
            for start in range(4):
                piece = run[start:]
                piece = piece[: len(piece) - len(piece) % 4]
                try:
                    if needle in decode(piece):
                        return True
                except ValueError:
                    continue
    return False


@pytest.mark.parametrize("offset", [0, 1, 2, 3, 5])
@pytest.mark.parametrize(
    "encode", [base64.b64encode, base64.urlsafe_b64encode], ids=["std", "urlsafe"]
)
def test_r3_2_short_key_embedded_in_long_base64_is_redacted(offset, encode) -> None:
    from base_harness.model.exchanges import _redact

    short = "k3y?>~Z!"  # 8 bytes: shorter than the old 12-byte core minimum
    blob = encode(b"a" * (30 + offset) + short.encode() + b"b" * 30)
    windows = [short.encode()[i : i + 3] for i in range(len(short) - 2)]
    assert any(_decodes_to(blob, w) for w in windows)  # visible before redaction
    safe, _ = _redact(b"data=" + blob, (short,))
    assert b"[redacted]" in safe
    # At most two key bytes can share a base64 group with neighbouring data.
    assert not any(_decodes_to(safe, w) for w in windows)


@pytest.mark.parametrize("chunk", [7, 16_384])
def test_r3_3_multi_member_gzip_is_fully_inflated(chunk) -> None:
    payload = json.dumps(reply()).encode()
    half = len(payload) // 2
    body = _gzip(payload[:half]) + _gzip(payload[half:])
    rec = Recorder(
        httpx.Response(200, headers={"content-encoding": "gzip"}, stream=_Chunks(body, chunk))
    )
    result = client_for(rec).complete([Message("user", "x")], [])
    assert result.message.content == "ok"


def test_r3_3_gzip_members_share_one_size_cap(monkeypatch) -> None:
    from base_harness.model import anthropic as module

    monkeypatch.setattr(module, "MAX_RESPONSE_BYTES", 1024 * 1024)
    member = _gzip(b" " * (256 * 1024))  # each member alone is under the cap
    rec = Recorder(_streamed(member * 8, "gzip"))
    with pytest.raises(ModelError, match="exceeds"):
        client_for(rec).complete([Message("user", "x")], [])


def test_r3_3_garbage_after_gzip_member_is_a_decoding_error() -> None:
    body = _gzip(json.dumps(reply()).encode()) + b"trailing garbage"
    rec = Recorder(_streamed(body, "gzip"))
    with pytest.raises(ModelError, match="DecodingError"):
        client_for(rec).complete([Message("user", "x")], [])


# ------------------------------------------------------------------ round 4 residuals


@pytest.mark.parametrize("alignment", [0, 1, 2])
@pytest.mark.parametrize(
    "encode", [base64.b64encode, base64.urlsafe_b64encode], ids=["std", "urlsafe"]
)
def test_r4_1_three_byte_key_redacted_at_every_alignment(alignment, encode) -> None:
    from base_harness.model.exchanges import _redact

    key = "k?~"  # 3 bytes: no whole base64 group encodes only key bytes at alignments 1, 2
    blob = encode(b"A" * (24 + alignment) + key.encode() + b"B" * 24)
    assert _decodes_to(blob, key.encode())  # visible before redaction
    safe, positions = _redact(b'{"blob": "' + blob + b'"}', (key,))
    assert not _decodes_to(safe, key.encode())
    assert safe == b'{"blob": "[redacted]"}'
    assert json.loads(positions) == [{"offset": 10, "length": len(blob)}]


def test_r4_1_base64_without_the_key_is_untouched() -> None:
    from base_harness.model.exchanges import _redact

    body = b'{"blob": "' + base64.b64encode(b"nothing secret here at all") + b'"}'
    assert _redact(body, ("k?~",)) == (body, "[]")


@pytest.mark.parametrize("first", [b"a" * 70_000, bytes(range(256)) * 274], ids=["flat", "mixed"])
@pytest.mark.parametrize("chunk", [7_919, 1 << 20])
def test_r4_2a_second_member_after_large_first_member_is_not_duplicated(first, chunk) -> None:
    import time

    from base_harness.model.anthropic import _read_bounded

    second = b"<second member>"
    body = _gzip(first) + _gzip(second)
    response = httpx.Response(
        200, headers={"content-encoding": "gzip"}, stream=_Chunks(body, chunk)
    )
    assert _read_bounded(response, time.monotonic() + 60) == first + second


@pytest.mark.parametrize(
    "body",
    [
        _gzip(json.dumps(reply()).encode()) + b"x",  # 1-byte garbage suffix
        _gzip(json.dumps(reply()).encode())[:-4],  # truncated member
        _gzip(json.dumps(reply()).encode()) + _gzip(b"tail")[:12],  # unfinished 2nd member
    ],
    ids=["garbage-suffix", "truncated", "unfinished-member"],
)
def test_r4_2b_trailing_or_unfinished_gzip_rejected(body) -> None:
    rec = Recorder(_streamed(body, "gzip"))
    with pytest.raises(ModelError, match="DecodingError"):
        client_for(rec, cfg=config(max_retries=2)).complete([Message("user", "x")], [])
    assert len(rec.requests) == 1


def test_r4_2c_empty_members_in_one_chunk_hit_the_deadline(monkeypatch) -> None:
    from types import SimpleNamespace

    from base_harness.model import anthropic as module

    clock = iter(range(10**9))
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    body = _gzip(b"") * 5_000  # no output at all, so no per-piece check would run
    response = httpx.Response(
        200, headers={"content-encoding": "gzip"}, stream=_Chunks(body, len(body))
    )
    with pytest.raises(httpx.ReadTimeout):
        module._read_bounded(response, read_deadline=50)
    assert next(clock) < 100  # stopped near the deadline, not after all 5,000 members


# ------------------------------------------------- audit follow-ups (TTL, replay, traits)


@pytest.mark.parametrize("ttl", ["5m", "1h"])
def test_provider_prompt_cache_ttl_accepted_for_anthropic(ttl) -> None:
    cfg = parse_model_config(
        _provider(api_format="anthropic", prompt_cache_ttl=ttl),
        {"ANTHROPIC_API_KEY": KEY},
        source="p.json",
    )
    assert cfg.prompt_cache_ttl == ttl
    default = parse_model_config(
        _provider(api_format="anthropic"), {"ANTHROPIC_API_KEY": KEY}, source="p.json"
    )
    assert default.prompt_cache_ttl is None


@pytest.mark.parametrize(
    "fields",
    [
        {"prompt_cache_ttl": "1h"},  # requires api_format anthropic
        {"api_format": "openai_responses", "prompt_cache_ttl": "5m"},
        {"api_format": "anthropic", "prompt_cache_ttl": "2h"},
        {"api_format": "anthropic", "prompt_cache_ttl": None},
        {"api_format": "anthropic", "prompt_cache_ttl": 3600},
    ],
)
def test_provider_rejects_invalid_prompt_cache_ttl(fields) -> None:
    with pytest.raises(ConfigError, match="prompt_cache_ttl"):
        parse_model_config(_provider(**fields), {"ANTHROPIC_API_KEY": KEY}, source="p.json")


def test_model_config_validates_prompt_cache_ttl() -> None:
    with pytest.raises(ConfigError, match="prompt_cache_ttl"):
        ModelConfig(prompt_cache_ttl="1h")  # default api_format is openai_responses
    with pytest.raises(ConfigError, match="prompt_cache_ttl"):
        config(prompt_cache_ttl="30m")
    assert config(prompt_cache_ttl="1h").prompt_cache_ttl == "1h"


def _ttl_conversation() -> list[Message]:
    call = ToolCall("toolu_t", "note", {}, "{}")
    return [
        Message("system", "sys"),
        Message("user", "go"),
        Message("assistant", "", (call,)),
        Message("tool", "done", tool_call_id="toolu_t", name="note"),
    ]


def test_one_hour_ttl_marks_tools_and_system_and_keeps_messages_at_five_minutes() -> None:
    rec = Recorder(ok())
    client_for(rec, cfg=config(prompt_cache_ttl="1h")).complete(_ttl_conversation(), [TOOL])
    (body,) = rec.bodies()
    one_hour = {"type": "ephemeral", "ttl": "1h"}
    assert body["tools"][-1]["cache_control"] == one_hour
    assert body["system"][-1]["cache_control"] == one_hour
    marks = [
        block["cache_control"]
        for message in body["messages"]
        for block in message["content"]
        if "cache_control" in block
    ]
    assert marks == [{"type": "ephemeral"}, {"type": "ephemeral"}]
    # Longer TTL first: the API renders tools -> system -> messages, so the 1h marks (tools,
    # system only) always precede the 5m message marks.
    text = json.dumps(body)
    assert text.count('"ttl": "1h"') == 2
    assert text.count('"cache_control"') == 4


@pytest.mark.parametrize("ttl", [None, "5m"])
def test_default_and_five_minute_ttl_send_plain_ephemeral(ttl) -> None:
    rec = Recorder(ok())
    client_for(rec, cfg=config(prompt_cache_ttl=ttl)).complete(_ttl_conversation(), [TOOL])
    (body,) = rec.bodies()
    assert '"ttl"' not in json.dumps(body)
    assert body["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert body["system"][-1]["cache_control"] == {"type": "ephemeral"}


def test_usage_reports_cache_creation_ttl_breakdown() -> None:
    usage = {
        "input_tokens": 10,
        "cache_read_input_tokens": 0,
        "cache_creation_input_tokens": 300,
        "cache_creation": {"ephemeral_5m_input_tokens": 100, "ephemeral_1h_input_tokens": 200},
        "output_tokens": 7,
    }
    result = client_for(Recorder(ok(reply(usage=usage)))).complete([Message("user", "x")], [])
    assert result.usage["cache_creation_tokens"] == 300
    assert result.usage["cache_creation_5m_tokens"] == 100
    assert result.usage["cache_creation_1h_tokens"] == 200
    # Malformed or absent breakdowns are ignored, never an error.
    malformed = {"ephemeral_5m_input_tokens": -1, "ephemeral_1h_input_tokens": "2"}
    bad = {**usage, "cache_creation": malformed}
    result = client_for(Recorder(ok(reply(usage=bad)))).complete([Message("user", "x")], [])
    assert not {"cache_creation_5m_tokens", "cache_creation_1h_tokens"} & set(result.usage)
    result = client_for(Recorder(ok(reply(usage={**usage, "cache_creation": [1]})))).complete(
        [Message("user", "x")], []
    )
    assert "cache_creation_5m_tokens" not in result.usage


def _tool_turn_reply(*blocks) -> httpx.Response:
    tool_use = {"type": "tool_use", "id": "toolu_r", "name": "http_get", "input": {"url": "/"}}
    return ok(reply([*blocks, tool_use], "tool_use"))


def _continue(client: AnthropicClient, first) -> None:
    history = [Message("user", "go"), first.message]
    history.append(Message("tool", "body", tool_call_id="toolu_r", name="http_get"))
    client.complete(history, [TOOL])


def test_thinking_cache_miss_disables_thinking_for_the_continuation() -> None:
    # A history produced by another client instance (restart, pause/resume, eviction).
    call = ToolCall("toolu_r", "http_get", {"url": "/"}, '{"url": "/"}')
    history = [
        Message("user", "go"),
        Message("assistant", "", (call,)),
        Message("tool", "body", tool_call_id="toolu_r", name="http_get"),
    ]
    rec = Recorder(ok())
    client_for(rec, cfg=config(reasoning_effort="high")).complete(history, [TOOL])
    (body,) = rec.bodies()
    assert body["thinking"] == {"type": "disabled"}
    assert "output_config" not in body
    assert not any(
        block["type"] in {"thinking", "redacted_thinking"}
        for message in body["messages"]
        for block in message["content"]
    )
    # The next fresh turn (no unknown tool_use in the latest assistant turn) thinks again.
    later = [*history, Message("assistant", "done"), Message("user", "next")]
    rec2 = Recorder(ok())
    client_for(rec2, cfg=config(reasoning_effort="high")).complete(later, [TOOL])
    assert rec2.bodies()[0]["thinking"] == {"type": "adaptive"}


def test_thinking_cache_hit_and_known_no_thinking_keep_adaptive_thinking() -> None:
    signed = {"type": "thinking", "thinking": "plan", "signature": "sig=="}
    for blocks, replayed in (([signed], [signed]), ((), [])):
        rec = Recorder(_tool_turn_reply(*blocks), ok())
        client = client_for(rec, cfg=config(reasoning_effort="high"))
        first = client.complete([Message("user", "go")], [TOOL])
        _continue(client, first)
        body = rec.bodies()[1]
        assert body["thinking"] == {"type": "adaptive"}
        assert body["output_config"] == {"effort": "high"}
        assistant = body["messages"][1]
        assert [b for b in assistant["content"] if b["type"] == "thinking"] == replayed


def test_thinking_cache_miss_on_always_thinking_model_keeps_configuration() -> None:
    call = ToolCall("toolu_r", "http_get", {"url": "/"}, '{"url": "/"}')
    history = [
        Message("user", "go"),
        Message("assistant", "", (call,)),
        Message("tool", "body", tool_call_id="toolu_r", name="http_get"),
    ]
    rec = Recorder(ok())
    cfg = config(model="claude-opus-5-5", reasoning_effort="high")
    client_for(rec, cfg=cfg).complete(history, [TOOL])
    body = rec.bodies()[0]
    assert body["thinking"] == {"type": "adaptive"}  # "disabled" is a 400 on this model


@pytest.mark.parametrize(
    ("model", "version", "thinking", "temperature"),
    [
        ("claude-sonnet-4-6", "2023-06-01", {"type": "disabled"}, True),
        ("claude-haiku-4-5-20251001", "2023-06-01", {"type": "disabled"}, True),
        ("claude-sonnet-4-6", "2026-10-21", {"type": "disabled"}, False),
        ("claude-opus-4-7", "2023-06-01", {"type": "disabled"}, False),
        ("claude-opus-5", "2023-06-01", {"type": "disabled"}, False),
        ("claude-sonnet-5", "2023-06-01", {"type": "disabled"}, False),
        ("claude-haiku-5-5", "2023-06-01", {"type": "disabled"}, False),
        ("claude-opus-5-5", "2023-06-01", None, False),
        ("claude-sonnet-5-5", "2023-06-01", None, False),
        ("claude-fable-5-2", "2023-06-01", None, False),
    ],
)
def test_effort_none_respects_model_generation(model, version, thinking, temperature) -> None:
    rec = Recorder(ok())
    cfg = config(model=model, anthropic_version=version, reasoning_effort="none", temperature=0.2)
    client_for(rec, cfg=cfg).complete([Message("user", "x")], [])
    body = rec.bodies()[0]
    assert body.get("thinking") == thinking
    assert ("temperature" in body) is temperature
    assert "output_config" not in body


@pytest.mark.parametrize("model", ["claude-opus-5-5", "claude-sonnet-5-5", "claude-fable-5-1"])
def test_required_tool_choice_rejected_before_sending_on_models_without_forced_tools(
    model,
) -> None:
    rec = Recorder(ok())
    client = client_for(rec, cfg=config(model=model, reasoning_effort="none"))
    with pytest.raises(ModelError, match="required"):
        client.complete([Message("user", "x")], [TOOL], tool_choice="required")
    assert rec.requests == []
    client.complete([Message("user", "x")], [TOOL], tool_choice="auto")
    assert rec.bodies()[0]["tool_choice"] == {"type": "auto"}


def test_mid_history_system_note_never_precedes_tool_results() -> None:
    call_a = ToolCall("toolu_a", "http_get", {"url": "/a"}, '{"url": "/a"}')
    call_b = ToolCall("toolu_b", "note", {}, "{}")
    messages = [
        Message("user", "go"),
        Message("assistant", "", (call_a, call_b)),
        Message("system", "operator note between tool_use and its results"),
        Message("tool", "body a", tool_call_id="toolu_a", name="http_get"),
        Message("user", "plain user text"),
        Message("tool", "body b", tool_call_id="toolu_b", name="note"),
    ]
    rec = Recorder(ok())
    client_for(rec).complete(messages, [TOOL, TOOL2])
    (body,) = rec.bodies()
    assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
    content = body["messages"][2]["content"]
    assert [b["type"] for b in content] == ["tool_result", "tool_result", "text", "text"]
    assert [b["tool_use_id"] for b in content[:2]] == ["toolu_a", "toolu_b"]
    assert content[2]["text"].startswith("[system]\n")
    assert content[3]["text"] == "plain user text"



@pytest.mark.parametrize("model", ["claude-opus-5", "claude-sonnet-5", "claude-haiku-5-5"])
def test_thinking_cache_miss_with_default_thinking_model_disables_thinking(model) -> None:
    # Empty effort sends no thinking field, but these models think when it is omitted.
    call = ToolCall("toolu_r", "http_get", {"url": "/"}, '{"url": "/"}')
    history = [
        Message("user", "go"),
        Message("assistant", "", (call,)),
        Message("tool", "body", tool_call_id="toolu_r", name="http_get"),
    ]
    rec = Recorder(ok())
    client_for(rec, cfg=config(model=model, reasoning_effort="")).complete(history, [TOOL])
    body = rec.bodies()[0]
    assert body["thinking"] == {"type": "disabled"}
    assert not {"output_config", "temperature"} & set(body)
    # Paired: a fresh conversation keeps the provider default (no thinking field at all).
    rec2 = Recorder(ok())
    client_for(rec2, cfg=config(model=model, reasoning_effort="")).complete(
        [Message("user", "go")], [TOOL]
    )
    assert "thinking" not in rec2.bodies()[0]


def test_thinking_cache_miss_without_default_thinking_sends_no_thinking_field() -> None:
    call = ToolCall("toolu_r", "http_get", {"url": "/"}, '{"url": "/"}')
    history = [
        Message("user", "go"),
        Message("assistant", "", (call,)),
        Message("tool", "body", tool_call_id="toolu_r", name="http_get"),
    ]
    for model in ("claude-sonnet-4-6", "claude-opus-4-7"):
        rec = Recorder(ok())
        client_for(rec, cfg=config(model=model, reasoning_effort="")).complete(history, [TOOL])
        assert "thinking" not in rec.bodies()[0]


@pytest.mark.parametrize(
    ("model", "effort"),
    [
        ("claude-sonnet-4-6", ""),  # no thinking when omitted
        ("claude-opus-4-7", ""),
        ("claude-opus-5", "none"),  # thinking explicitly disabled
        ("claude-sonnet-5", "none"),
        ("claude-haiku-5-5", "none"),
    ],
)
def test_required_tool_choice_sent_when_thinking_is_not_active(model, effort) -> None:
    rec = Recorder(ok())
    client_for(rec, cfg=config(model=model, reasoning_effort=effort)).complete(
        [Message("user", "x")], [TOOL], tool_choice="required"
    )
    body = rec.bodies()[0]
    assert body["tool_choice"] == {"type": "any"}
    assert body.get("thinking", {"type": "disabled"}) == {"type": "disabled"}


@pytest.mark.parametrize(
    ("model", "effort"),
    [
        ("claude-sonnet-4-6", "high"),  # thinking configured
        ("claude-opus-5", ""),  # thinks by default when the field is omitted
        ("claude-fable-5", "none"),  # thinking cannot be disabled
    ],
)
def test_required_tool_choice_rejected_when_thinking_is_active(model, effort) -> None:
    rec = Recorder(ok())
    with pytest.raises(ModelError, match="required"):
        client_for(rec, cfg=config(model=model, reasoning_effort=effort)).complete(
            [Message("user", "x")], [TOOL], tool_choice="required"
        )
    assert rec.requests == []


def test_required_tool_choice_allowed_when_replay_fallback_disables_thinking() -> None:
    call = ToolCall("toolu_r", "http_get", {"url": "/"}, '{"url": "/"}')
    history = [
        Message("user", "go"),
        Message("assistant", "", (call,)),
        Message("tool", "body", tool_call_id="toolu_r", name="http_get"),
    ]
    rec = Recorder(ok())
    client_for(rec, cfg=config(model="claude-opus-5", reasoning_effort="")).complete(
        history, [TOOL], tool_choice="required"
    )
    body = rec.bodies()[0]
    assert (body["thinking"], body["tool_choice"]) == ({"type": "disabled"}, {"type": "any"})


# ------------------------------------------------- preserved thinking (prefix binding)
# Contract (Messages API, preserved thinking): on Claude Fable/Mythos 5.1+, Opus 5.5,
# Sonnet 5.5 and Haiku 5.5 a thinking block is valid only behind the system prompt, tool set
# and earlier messages that produced it, and behind the thinking block before it. Replaying
# it after an edit is a 400 ("bound to a different conversation"); stripping thinking blocks
# (text and tool_use stay) is the documented recovery. Blocks may be removed from the front
# or the end of the history, never from the middle.

ALWAYS_THINKING = ["claude-mythos-5-2", "claude-opus-5-5"]


def _signed(n: int) -> dict:
    return {"type": "thinking", "thinking": "", "signature": f"sig-{n}=="}


def _bound_tool_reply(n: int) -> httpx.Response:
    tool_use = {"type": "tool_use", "id": f"toolu_{n}", "name": "http_get", "input": {"n": n}}
    return ok(reply([_signed(n), tool_use], "tool_use"))


def _bound_result(n: int) -> Message:
    return Message("tool", f"body {n}", tool_call_id=f"toolu_{n}", name="http_get")


def _replayed_thinking(body: dict) -> list[dict]:
    return [
        block
        for message in body["messages"]
        if message["role"] == "assistant"
        for block in message["content"]
        if block["type"] in {"thinking", "redacted_thinking"}
    ]


def _wire_types(body: dict) -> list[list[str]]:
    return [[block["type"] for block in message["content"]] for message in body["messages"]]


def _two_tool_turns(model: str, effort: str = "high", *later: httpx.Response):
    """A client that produced tool turns 1 and 2, its recorder and the append-only history."""
    rec = Recorder(_bound_tool_reply(1), _bound_tool_reply(2), *later)
    client = client_for(rec, cfg=config(model=model, reasoning_effort=effort))
    history = [Message("system", "sys"), Message("user", "go")]
    for n in (1, 2):
        history += [client.complete(history, [TOOL]).message, _bound_result(n)]
    return rec, client, history


@pytest.mark.parametrize("model", ALWAYS_THINKING)
def test_always_thinking_models_bind_thinking_and_reject_forced_tools(model) -> None:
    traits = model_traits(model)
    assert traits.thinking_always_on and traits.rejects_forced_tool and traits.binds_thinking
    assert traits.rejects_sampling and traits.thinks_by_default


@pytest.mark.parametrize(
    ("model", "binds"),
    [
        ("claude-fable-5-2", True),
        ("claude-mythos-5-1", True),
        ("claude-sonnet-5-5", True),
        ("claude-haiku-5-5", True),
        ("claude-fable-5", False),
        ("claude-opus-5", False),
        ("claude-sonnet-5", False),
        ("claude-sonnet-4-6", False),
        ("claude-haiku-4-5-20251001", False),
        ("some-other-model", False),
    ],
)
def test_thinking_binding_trait_by_model_generation(model, binds) -> None:
    assert model_traits(model).binds_thinking is binds


@pytest.mark.parametrize("model", ALWAYS_THINKING)
def test_append_only_history_replays_every_thinking_block_verbatim(model) -> None:
    rec, client, history = _two_tool_turns(model, "high", ok())
    client.complete(history, [TOOL])
    body = rec.bodies()[2]
    assert _replayed_thinking(body) == [_signed(1), _signed(2)]
    assert _wire_types(body) == [
        ["text"],
        ["thinking", "tool_use"],
        ["tool_result"],
        ["thinking", "tool_use"],
        ["tool_result"],
    ]
    assert body["thinking"] == {"type": "adaptive"}
    assert body["output_config"] == {"effort": "high"}


@pytest.mark.parametrize("model", ALWAYS_THINKING)
def test_keep_tail_compaction_strips_thinking_bound_to_the_replaced_history(model) -> None:
    rec, client, history = _two_tool_turns(model, "high", _bound_tool_reply(3), ok())
    # Turn 1 is rolled up into the first user message; turn 2 is kept verbatim.
    compacted = [
        history[0],
        Message("user", "go\n\n[checkpoint] turn 1 rolled up"),
        *history[4:],
    ]
    third = client.complete(compacted, [TOOL])
    body = rec.bodies()[2]
    assert _replayed_thinking(body) == []  # sig-2 was produced behind the full history
    assert _wire_types(body) == [["text"], ["tool_use"], ["tool_result"]]
    assert body["messages"][1]["content"][0]["id"] == "toolu_2"
    # "disabled" is a 400 on these models: thinking stays configured, only the blocks go.
    assert body["thinking"] == {"type": "adaptive"}
    assert body["output_config"] == {"effort": "high"}
    # The reply to the compacted request is bound to the compacted history and is replayed
    # while that history stays append-only; the retained turn's block stays out.
    client.complete([*compacted, third.message, _bound_result(3)], [TOOL])
    after = rec.bodies()[3]
    assert _replayed_thinking(after) == [_signed(3)]
    assert _wire_types(after)[1:] == [
        ["tool_use"],
        ["tool_result"],
        ["thinking", "tool_use"],
        ["tool_result"],
    ]


@pytest.mark.parametrize("model", ALWAYS_THINKING)
def test_condensed_earlier_tool_result_invalidates_only_later_thinking(model) -> None:
    rec, client, history = _two_tool_turns(model, "medium", ok())
    condensed = list(history)
    condensed[3] = Message("tool", "[compacted]", tool_call_id="toolu_1", name="http_get")
    client.complete(condensed, [TOOL])
    body = rec.bodies()[2]
    # Turn 1 still sits behind the history that produced it; turn 2 follows the edit.
    assert _replayed_thinking(body) == [_signed(1)]
    assert _wire_types(body)[1] == ["thinking", "tool_use"]
    assert _wire_types(body)[3] == ["tool_use"]
    assert body["thinking"] == {"type": "adaptive"}


@pytest.mark.parametrize("model", ALWAYS_THINKING)
@pytest.mark.parametrize("edit", ["system", "tools"])
def test_changed_system_prompt_or_tool_set_invalidates_every_thinking_block(model, edit) -> None:
    rec, client, history = _two_tool_turns(model, "high", ok(), ok())
    if edit == "system":
        client.complete([Message("system", "sys v2"), *history[1:]], [TOOL])
    else:
        client.complete(history, [TOOL, TOOL2])
    assert _replayed_thinking(rec.bodies()[2]) == []
    # Paired: reordering nothing and changing nothing keeps both blocks.
    client.complete(history, [TOOL])
    assert _replayed_thinking(rec.bodies()[3]) == [_signed(1), _signed(2)]


@pytest.mark.parametrize("model", ALWAYS_THINKING)
def test_tool_set_binding_ignores_tool_order(model) -> None:
    rec = Recorder(_bound_tool_reply(1), ok())
    client = client_for(rec, cfg=config(model=model, reasoning_effort="high"))
    history = [Message("user", "go")]
    history += [client.complete(history, [TOOL, TOOL2]).message, _bound_result(1)]
    client.complete(history, [TOOL2, TOOL])
    assert _replayed_thinking(rec.bodies()[1]) == [_signed(1)]


@pytest.mark.parametrize("model", ALWAYS_THINKING)
def test_tool_free_reply_between_tool_turns_breaks_the_thinking_chain(model) -> None:
    # The thinking of a tool-free reply is not kept (Message has no provider fields), so a
    # later block would follow a hole in the middle of the run: the earlier run is dropped.
    final = ok(reply([_signed(9), {"type": "text", "text": "done"}]))
    rec = Recorder(_bound_tool_reply(1), final, ok(), _bound_tool_reply(2), ok())
    client = client_for(rec, cfg=config(model=model, reasoning_effort="high"))
    history = [Message("user", "go")]
    history += [client.complete(history, [TOOL]).message, _bound_result(1)]
    history += [client.complete(history, [TOOL]).message, Message("user", "next")]
    client.complete(history, [TOOL])
    assert _replayed_thinking(rec.bodies()[2]) == [_signed(1)]  # a trailing hole is allowed
    history += [client.complete(history, [TOOL]).message, _bound_result(2)]
    client.complete(history, [TOOL])
    body = rec.bodies()[4]
    assert _replayed_thinking(body) == [_signed(2)]
    assert _wire_types(body) == [
        ["text"],
        ["tool_use"],
        ["tool_result"],
        ["text"],
        ["text"],
        ["thinking", "tool_use"],
        ["tool_result"],
    ]


@pytest.mark.parametrize("model", ALWAYS_THINKING)
def test_unknown_turn_in_the_middle_keeps_only_the_latest_thinking_run(model) -> None:
    rec, client, history = _two_tool_turns(model, "high", _bound_tool_reply(3), ok())
    history += [client.complete(history, [TOOL]).message, _bound_result(3)]
    del client._adapter._thinking[("toolu_2",)]  # as after FIFO eviction or a resume
    client.complete(history, [TOOL])
    assert _replayed_thinking(rec.bodies()[3]) == [_signed(3)]


def test_compaction_on_a_binding_model_that_can_disable_thinking_disables_it() -> None:
    # Haiku 5.5 binds thinking blocks but accepts "disabled": the stale latest tool turn
    # takes the same fallback as a cache miss.
    rec, client, history = _two_tool_turns("claude-haiku-5-5", "high", ok(), ok())
    compacted = [history[0], Message("user", "go\n\n[checkpoint]"), *history[4:]]
    client.complete(compacted, [TOOL])
    body = rec.bodies()[2]
    assert body["thinking"] == {"type": "disabled"}
    assert "output_config" not in body
    assert _replayed_thinking(body) == []
    # Paired: the unedited history keeps adaptive thinking and both blocks.
    client.complete(history, [TOOL])
    assert rec.bodies()[3]["thinking"] == {"type": "adaptive"}
    assert _replayed_thinking(rec.bodies()[3]) == [_signed(1), _signed(2)]


@pytest.mark.parametrize("model", ["claude-sonnet-4-6", "claude-opus-5", "claude-fable-5"])
def test_models_without_thinking_binding_keep_replaying_after_compaction(model) -> None:
    # These models do not run the conversation check; with thinking enabled their latest
    # tool turn must keep its thinking blocks.
    rec, client, history = _two_tool_turns(model, "high", ok())
    compacted = [history[0], Message("user", "go\n\n[checkpoint]"), *history[4:]]
    client.complete(compacted, [TOOL])
    body = rec.bodies()[2]
    assert _replayed_thinking(body) == [_signed(2)]
    assert body["thinking"] == {"type": "adaptive"}


@pytest.mark.parametrize("model", ALWAYS_THINKING)
@pytest.mark.parametrize("effort", ["", "none", "medium", "high"])
def test_required_tool_choice_refused_on_always_thinking_models(model, effort) -> None:
    rec = Recorder(ok(), ok())
    client = client_for(rec, cfg=config(model=model, reasoning_effort=effort))
    with pytest.raises(ModelError, match="forced tool use is rejected"):
        client.complete([Message("user", "x")], [TOOL], tool_choice="required")
    with pytest.raises(ModelError, match="forced tool use is rejected"):
        client.estimate_payload_bytes([Message("user", "x")], [TOOL], tool_choice="required")
    assert rec.requests == []
    # Paired: "auto" and "none" are sent, and thinking is never sent as disabled.
    client.complete([Message("user", "x")], [TOOL], tool_choice="auto")
    client.complete([Message("user", "x")], [TOOL], tool_choice="none")
    auto, none = rec.bodies()
    assert (auto["tool_choice"], none["tool_choice"]) == ({"type": "auto"}, {"type": "none"})
    for body in (auto, none):
        assert body.get("thinking", {"type": "adaptive"}) == {"type": "adaptive"}


@pytest.mark.parametrize("model", ALWAYS_THINKING)
def test_required_tool_choice_refused_after_compaction_on_always_thinking_models(model) -> None:
    # The stripped-thinking fallback must not make forced tool use look acceptable.
    rec, client, history = _two_tool_turns(model, "high")
    compacted = [history[0], Message("user", "go\n\n[checkpoint]"), *history[4:]]
    with pytest.raises(ModelError, match="forced tool use is rejected"):
        client.complete(compacted, [TOOL], tool_choice="required")
    assert len(rec.requests) == 2


# ------------------------------------------------ binding follows the wire, not the input
# Contract: the binding is a digest of the request as it is sent, so two message lists that
# send the same wire history have the same binding and keep the same thinking blocks.


def _noted_tool_turns(model: str, *later: httpx.Response):
    """Tool turns 1 and 2 with an operator note next to result 1, in both input orders."""
    rec = Recorder(_bound_tool_reply(1), _bound_tool_reply(2), *later)
    client = client_for(rec, cfg=config(model=model, reasoning_effort="high"))
    head = [Message("system", "sys"), Message("user", "go")]
    first = client.complete(head, [TOOL]).message
    note = Message("system", "operator note")
    result_first = [*head, first, _bound_result(1), note]
    second = client.complete(result_first, [TOOL]).message
    tail = [second, _bound_result(2)]
    note_first = [*head, first, note, _bound_result(1), *tail]
    return rec, client, [*result_first, *tail], note_first


@pytest.mark.parametrize("model", [*ALWAYS_THINKING, "claude-haiku-5-5"])
def test_swapped_system_note_and_tool_result_keep_binding_and_thinking(model) -> None:
    rec, client, result_first, note_first = _noted_tool_turns(model, ok(), ok())
    bindings = [client._adapter.request(h, [TOOL])[1] for h in (result_first, note_first)]
    assert bindings[0] is not None and bindings[0] == bindings[1]
    client.complete(result_first, [TOOL])
    client.complete(note_first, [TOOL])
    same, swapped = rec.bodies()[2:]
    assert swapped == same  # one wire request, whichever order the caller used
    assert _wire_types(swapped)[2] == ["tool_result", "text"]
    assert _replayed_thinking(swapped) == [_signed(1), _signed(2)]
    # Haiku 5.5 would fall back to "disabled" if the swap looked like an edit.
    assert swapped["thinking"] == {"type": "adaptive"}
    assert swapped["output_config"] == {"effort": "high"}


@pytest.mark.parametrize("model", [*ALWAYS_THINKING, "claude-haiku-5-5"])
def test_edited_system_note_changes_binding_and_drops_later_thinking(model) -> None:
    # Paired with the swap: a binding that never changed would replay sig-2 here.
    rec, client, result_first, _ = _noted_tool_turns(model, ok())
    edited = list(result_first)
    edited[4] = Message("system", "operator note v2")
    assert (
        client._adapter.request(edited, [TOOL])[1]
        != client._adapter.request(result_first, [TOOL])[1]
    )
    client.complete(edited, [TOOL])
    body = rec.bodies()[2]
    assert _wire_types(body)[3] == ["tool_use"]
    assert _signed(2) not in _replayed_thinking(body)


def test_binding_reads_blank_and_placeholder_text_as_the_same_wire() -> None:
    adapter = client_for(Recorder(), cfg=config(model="claude-mythos-5-2"))._adapter
    blank = adapter.request([Message("user", "  ")], [TOOL])
    placeholder = adapter.request([Message("user", "(empty)")], [TOOL])
    assert blank[0]["messages"] == placeholder[0]["messages"]
    assert blank[1] == placeholder[1]
    assert adapter.request([Message("user", "other")], [TOOL])[1] != blank[1]


# ------------------------------------------------------- thinking keeps its block position
# Contract: a replayed assistant turn has the block order the model produced. A thinking
# block whose position cannot be rebuilt from a Message is not replayed at all.

_SAID = {"type": "text", "text": "fetching"}
_REPLAY_MODELS = ["claude-sonnet-4-6", "claude-haiku-5-5", *ALWAYS_THINKING]


def _replayed_turn(model: str, *blocks: dict) -> dict:
    """The request body that continues a tool-calling reply made of `blocks` + tool_use."""
    rec = Recorder(_tool_turn_reply(*blocks), ok())
    client = client_for(rec, cfg=config(model=model, reasoning_effort="high"))
    _continue(client, client.complete([Message("user", "go")], [TOOL]))
    return rec.bodies()[1]


@pytest.mark.parametrize("model", _REPLAY_MODELS)
def test_thinking_after_text_is_replayed_in_its_original_position(model) -> None:
    body = _replayed_turn(model, _SAID, _signed(1))
    content = body["messages"][1]["content"]
    assert [block["type"] for block in content] == ["text", "thinking", "tool_use"]
    assert content[:2] == [_SAID, _signed(1)]
    assert body["thinking"] == {"type": "adaptive"}


@pytest.mark.parametrize("model", _REPLAY_MODELS)
def test_thinking_between_tool_calls_is_replayed_in_its_original_position(model) -> None:
    redacted = {"type": "redacted_thinking", "data": "opaque"}
    calls = [
        {"type": "tool_use", "id": f"toolu_{n}", "name": "http_get", "input": {"n": n}}
        for n in (1, 2)
    ]
    reply_blocks = [_signed(1), _SAID, redacted, calls[0], _signed(2), calls[1]]
    rec = Recorder(ok(reply(reply_blocks, "tool_use")), ok())
    client = client_for(rec, cfg=config(model=model, reasoning_effort="high"))
    first = client.complete([Message("user", "go")], [TOOL])
    client.complete(
        [Message("user", "go"), first.message, _bound_result(1), _bound_result(2)], [TOOL]
    )
    assert rec.bodies()[1]["messages"][1]["content"] == reply_blocks


@pytest.mark.parametrize("model", _REPLAY_MODELS)
def test_thinking_between_merged_text_blocks_is_not_replayed(model) -> None:
    # Two text blocks become one Message text: the thinking between them has no position.
    body = _replayed_turn(model, _SAID, _signed(1), {"type": "text", "text": " more"})
    assert _replayed_thinking(body) == []
    assert _wire_types(body)[1] == ["text", "tool_use"]
    if model_traits(model).thinking_always_on:
        assert body["thinking"] == {"type": "adaptive"}  # "disabled" is a 400 here
    else:
        assert body["thinking"] == {"type": "disabled"}  # the unknown-thinking fallback


@pytest.mark.parametrize("model", _REPLAY_MODELS)
def test_leading_thinking_is_replayed_whatever_follows_it(model) -> None:
    # Paired with the case above: only a mid-turn position needs the reply to be rebuildable.
    body = _replayed_turn(model, _signed(1), _SAID, {"type": "text", "text": " more"})
    assert _wire_types(body)[1] == ["thinking", "text", "tool_use"]
    assert body["thinking"] == {"type": "adaptive"}


def test_mid_turn_thinking_is_dropped_when_the_turn_no_longer_rebuilds() -> None:
    # The caller emptied the assistant text, so "after the text block" no longer exists.
    rec = Recorder(_tool_turn_reply(_SAID, _signed(1)), ok(), ok())
    client = client_for(rec, cfg=config(reasoning_effort="high"))
    first = client.complete([Message("user", "go")], [TOOL]).message
    result = Message("tool", "body", tool_call_id="toolu_r", name="http_get")
    client.complete(
        [Message("user", "go"), Message("assistant", "", first.tool_calls), result], [TOOL]
    )
    assert _wire_types(rec.bodies()[1])[1] == ["tool_use"]
    assert rec.bodies()[1]["thinking"] == {"type": "disabled"}
    client.complete([Message("user", "go"), first, result], [TOOL])
    assert _wire_types(rec.bodies()[2])[1] == ["text", "thinking", "tool_use"]


@pytest.mark.parametrize("model", _REPLAY_MODELS)
def test_unrebuildable_reply_invalidates_stale_cached_thinking_on_id_reuse(model) -> None:
    # gpt-6.2-astra Iter13 13B R2: when a second reply reuses the same tool_use id under the same
    # binding but has unrebuildable mid-turn thinking (between merged text blocks), the earlier
    # cached signature must be invalidated rather than replayed.
    rec = Recorder(
        _tool_turn_reply(_signed(1)),
        _tool_turn_reply(_SAID, _signed(2), {"type": "text", "text": " more"}),
        ok(),
    )
    client = client_for(rec, cfg=config(model=model, reasoning_effort="high"))
    client.complete([Message("user", "go")], [TOOL])
    second = client.complete([Message("user", "go")], [TOOL]).message
    result = Message("tool", "body", tool_call_id="toolu_r", name="http_get")
    client.complete([Message("user", "go"), second, result], [TOOL])
    assert _replayed_thinking(rec.bodies()[2]) == []
    assert _wire_types(rec.bodies()[2])[1] == ["text", "tool_use"]
