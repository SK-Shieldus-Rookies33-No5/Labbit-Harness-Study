"""ENH-11 model failover chain: provider-1 `fallback_provider_files` and FailoverModelClient.

Contract: a role whose provider fails transiently (timeout, 408/429/quota, 5xx, connection) is
served by the next provider of its chain in the same call, and a `model_failover` record
(role, provider labels, reason code, cooldown; never keys or prompts) is reported. A client,
auth or request error, a context limit, an exhausted deadline or a cancellation is raised at
once. Providers without `fallback_provider_files` are built exactly as before.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock

import httpx
import openai
import pytest
from openai.types.responses import Response

from base_harness.app import Harness
from base_harness.config import (
    FAILOVER_COOLDOWN_DEFAULT_S,
    ConfigError,
    HarnessConfig,
    ModelConfig,
    load_model_config,
)
from base_harness.deadline import Deadline, DeadlineExceeded, deadline_scope
from base_harness.errors import ModelContextLimitError, ModelError, ModelExchangeCaptureError
from base_harness.model import (
    AnthropicClient,
    ClaudeCliClient,
    FailoverModelClient,
    OpenAICompatClient,
    build_model_client,
)
from base_harness.model.exchanges import ExchangeCapture
from base_harness.model.failover import ModelFailover, failover_reason
from base_harness.run_plan import backfill_provider_models
from base_harness.types import FinishReason, Message, ModelResponse

REPO = Path(__file__).resolve().parents[1]
REQUEST = httpx.Request("POST", "https://provider.example.invalid/v1/responses")
MESSAGES = [Message(role="system", content="s"), Message(role="user", content="u")]


# ------------------------------------------------------------------ helpers


def reply(text: str = "ok") -> ModelResponse:
    return ModelResponse(
        message=Message(role="assistant", content=text), finish_reason=FinishReason.STOP
    )


def status_error(cls: type[openai.APIStatusError], status: int) -> openai.APIStatusError:
    return cls("provider said no", response=httpx.Response(status, request=REQUEST), body=None)


def wrapped(cause: BaseException, *, retryable: bool) -> ModelError:
    """The shape OpenAICompatClient raises: `ModelError(...) from <SDK error>`."""
    error = ModelError("model call failed", retryable=retryable)
    error.__cause__ = cause
    return error


class _AnthropicStatus(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status_code = status


def suppressed(cause: BaseException, *, retryable: bool) -> ModelError:
    """The shape AnthropicClient raises: `raise ModelError(...) from None` inside `except`."""
    try:
        try:
            raise cause
        except BaseException:
            raise ModelError("anthropic call failed", retryable=retryable) from None
    except ModelError as error:
        return error


class FakeClient:
    """A scripted member: each call pops an exception to raise or a response to return."""

    def __init__(self, name: str, *script: ModelResponse | BaseException) -> None:
        self.name = name
        self.script = list(script)
        self.calls: list[tuple[list[Message], str | None]] = []
        self.sessions: set[str] = set()
        self.released: list[str] = []
        self.closed = False
        self.model_config = ModelConfig(model=name)

    def complete(
        self,
        messages: Any,
        tools: Any,
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse:
        self.calls.append((list(messages), prompt_cache_key))
        item = self.script.pop(0) if self.script else reply(self.name)
        if isinstance(item, BaseException):
            if prompt_cache_key is not None:
                self.sessions.discard(prompt_cache_key)
            raise item
        if prompt_cache_key is not None:
            self.sessions.add(prompt_cache_key)
        return item

    resumes_sessions = True

    def holds_session(self, prompt_cache_key: str) -> bool:
        return prompt_cache_key in self.sessions

    def release_sessions(self, prompt_cache_key: str) -> None:
        self.released.append(prompt_cache_key)
        self.sessions.discard(prompt_cache_key)

    def close(self) -> None:
        self.closed = True


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def chain(
    *clients: FakeClient, cooldown_s: float = 60.0, clock: Clock | None = None
) -> tuple[FailoverModelClient, list[ModelFailover]]:
    events: list[ModelFailover] = []
    client = FailoverModelClient(
        clients,
        [c.name for c in clients],
        role="planner",
        cooldown_s=cooldown_s,
        on_failover=events.append,
        clock=clock or Clock(),
    )
    return client, events


# ------------------------------------------------------------------ (a) transient -> failover

TRANSIENT: dict[str, tuple[Callable[[], BaseException], str]] = {
    "sdk_timeout": (
        lambda: wrapped(openai.APITimeoutError(request=REQUEST), retryable=True),
        "timeout",
    ),
    "raw_timeout": (lambda: TimeoutError("round timeout"), "timeout"),
    "httpx_read_timeout": (lambda: httpx.ReadTimeout("slow", request=REQUEST), "timeout"),
    "http_408": (lambda: wrapped(status_error(openai.APIStatusError, 408), retryable=True),
                 "timeout"),
    "http_429": (lambda: wrapped(status_error(openai.RateLimitError, 429), retryable=True),
                 "rate_limited"),
    # openai_compat marks a ChatGPT plan/quota limit non-retryable for the same provider.
    "quota_429": (lambda: wrapped(status_error(openai.RateLimitError, 429), retryable=False),
                  "rate_limited"),
    "http_503": (lambda: wrapped(status_error(openai.InternalServerError, 503), retryable=True),
                 "server_error"),
    "anthropic_502": (lambda: suppressed(_AnthropicStatus(502), retryable=True),
                      "server_error"),
    "connect_error": (lambda: httpx.ConnectError("refused", request=REQUEST),
                      "connection_error"),
    "remote_protocol": (lambda: httpx.RemoteProtocolError("eof", request=REQUEST),
                        "connection_error"),
    "connection_refused": (lambda: ConnectionRefusedError("refused"), "connection_error"),
    "anthropic_transport": (
        lambda: suppressed(httpx.ConnectError("refused", request=REQUEST), retryable=True),
        "connection_error",
    ),
    "sdk_connection": (
        lambda: wrapped(openai.APIConnectionError(request=REQUEST), retryable=True),
        "connection_error",
    ),
    "retryable_cli": (lambda: ModelError("CLI exited 1", retryable=True), "transient_error"),
}


@pytest.mark.parametrize("case", sorted(TRANSIENT))
def test_transient_primary_failure_is_served_by_fallback(case: str) -> None:
    make, reason = TRANSIENT[case]
    primary, fallback = FakeClient("spark-high", make()), FakeClient("basalt")
    client, events = chain(primary, fallback)

    result = client.complete(MESSAGES, [], prompt_cache_key="run-1")

    assert result.message.content == "basalt"
    assert len(primary.calls) == 1 and len(fallback.calls) == 1
    assert fallback.calls[0] == (MESSAGES, "run-1")  # same request, nothing dropped
    assert events == [ModelFailover("planner", "spark-high", "basalt", reason, 60.0)]
    assert events[0].as_event() == {
        "event": "model_failover",
        "role": "planner",
        "from_provider": "spark-high",
        "to_provider": "basalt",
        "reason_code": reason,
        "cooldown_seconds": 60.0,
    }


# ------------------------------------------------------------------ (b) client errors: no failover

PERMANENT: dict[str, Callable[[], BaseException]] = {
    "http_400": lambda: wrapped(status_error(openai.BadRequestError, 400), retryable=False),
    "http_401": lambda: wrapped(status_error(openai.AuthenticationError, 401), retryable=False),
    "http_403": lambda: wrapped(status_error(openai.PermissionDeniedError, 403), retryable=False),
    "http_404": lambda: wrapped(status_error(openai.NotFoundError, 404), retryable=False),
    "anthropic_401": lambda: suppressed(_AnthropicStatus(401), retryable=False),
    "context_limit": lambda: ModelContextLimitError("too long", provider_code="x"),
    "deadline": lambda: DeadlineExceeded(),
    "cancelled": lambda: ModelError("run cancelled"),
    "malformed": lambda: ModelError("Malformed Responses output: expected a list"),
    "capture_abort": lambda: ModelExchangeCaptureError(),
    "keyboard_interrupt": lambda: KeyboardInterrupt(),
}


@pytest.mark.parametrize("case", sorted(PERMANENT))
def test_client_auth_and_cancellation_errors_do_not_fail_over(case: str) -> None:
    error = PERMANENT[case]()
    primary, fallback = FakeClient("primary", error), FakeClient("fallback")
    client, events = chain(primary, fallback)

    with pytest.raises(type(error)) as caught:
        client.complete(MESSAGES, [])

    assert caught.value is error
    assert fallback.calls == [] and events == []
    # The primary was not tripped: the next call goes to it again.
    assert client.complete(MESSAGES, []).message.content == "primary"
    assert fallback.calls == []


def test_failover_reason_reads_the_first_status_in_the_chain() -> None:
    # A 400 caused by an earlier timeout is still a client error of this request.
    inner = openai.APITimeoutError(request=REQUEST)
    outer = status_error(openai.BadRequestError, 400)
    outer.__context__ = inner
    assert failover_reason(wrapped(outer, retryable=False)) is None
    assert failover_reason(ValueError("bug")) is None


# ------------------------------------------------------------------ (c) circuit breaker


def test_cooldown_skips_tripped_primary_then_recovers_to_it() -> None:
    clock = Clock()
    primary = FakeClient("primary", TimeoutError("t"))
    fallback = FakeClient("fallback")
    client, events = chain(primary, fallback, cooldown_s=60.0, clock=clock)

    assert client.complete(MESSAGES, []).message.content == "fallback"
    clock.now += 30
    assert client.complete(MESSAGES, []).message.content == "fallback"
    assert len(primary.calls) == 1  # skipped while cooling down, without a new event
    assert len(events) == 1

    clock.now += 31  # cooldown expired
    assert client.complete(MESSAGES, []).message.content == "primary"
    assert client.complete(MESSAGES, []).message.content == "primary"
    assert len(primary.calls) == 3 and len(fallback.calls) == 2


def test_all_cooling_tries_least_recently_failed_once_then_raises() -> None:
    clock = Clock()
    a_error, b_error, a_again = TimeoutError("a"), TimeoutError("b"), TimeoutError("a2")
    a, b = FakeClient("a", a_error, a_again), FakeClient("b", b_error)
    client, events = chain(a, b, clock=clock)

    with pytest.raises(TimeoutError) as first:
        client.complete(MESSAGES, [])
    assert first.value is b_error

    clock.now += 5  # both cooling; a failed longest ago
    with pytest.raises(TimeoutError) as second:
        client.complete(MESSAGES, [])
    assert second.value is a_again
    assert (len(a.calls), len(b.calls)) == (2, 1)  # a tried once more, b not again
    assert [(e.from_provider, e.to_provider) for e in events] == [("a", "b")]

    clock.now += 5  # still all cooling; b now failed longest ago and answers
    assert client.complete(MESSAGES, []).message.content == "b"
    assert client.complete(MESSAGES, []).message.content == "b"  # b no longer cooling
    assert len(a.calls) == 2

    clock.now += 60  # a's cooldown expired: the chain returns to its primary
    assert client.complete(MESSAGES, []).message.content == "a"


def test_three_provider_chain_reaches_the_last_and_reports_each_switch() -> None:
    a = FakeClient("a", wrapped(status_error(openai.InternalServerError, 500), retryable=True))
    b = FakeClient("b", wrapped(status_error(openai.RateLimitError, 429), retryable=True))
    c = FakeClient("c")
    client, events = chain(a, b, c)

    assert client.complete(MESSAGES, []).message.content == "c"
    assert [(e.from_provider, e.to_provider, e.reason_code) for e in events] == [
        ("a", "b", "server_error"),
        ("b", "c", "rate_limited"),
    ]


# ------------------------------------------------------------------ (d) all fail / deadline


def test_all_providers_failing_raises_the_last_error() -> None:
    last = wrapped(status_error(openai.InternalServerError, 503), retryable=True)
    a, b = FakeClient("a", TimeoutError("a")), FakeClient("b", last)
    client, events = chain(a, b)

    with pytest.raises(ModelError) as caught:
        client.complete(MESSAGES, [])

    assert caught.value is last and caught.value.retryable  # callers keep their handling
    assert (len(a.calls), len(b.calls)) == (1, 1)
    assert len(events) == 1


def test_no_fallback_attempt_when_the_outer_deadline_is_spent() -> None:
    error = TimeoutError("round timeout")
    primary, fallback = FakeClient("primary", error), FakeClient("fallback")
    client, events = chain(primary, fallback)
    nearly_over = Deadline(100.5, clock=lambda: 100.0, label="planner_round")

    with deadline_scope(nearly_over), pytest.raises(TimeoutError) as caught:
        client.complete(MESSAGES, [])

    assert caught.value is error
    assert fallback.calls == [] and events == []

    with deadline_scope(Deadline(500.0, clock=lambda: 100.0)):
        assert client.complete(MESSAGES, []).message.content == "fallback"


# ------------------------------------------------------------------ (e) sessions


def test_provider_switch_never_reuses_the_previous_providers_session() -> None:
    clock = Clock()
    primary = FakeClient("primary", reply("r1"), TimeoutError("t"))
    fallback = FakeClient("fallback")
    client, _ = chain(primary, fallback, clock=clock)

    client.complete(MESSAGES, [], prompt_cache_key="planner:run")
    assert client.holds_session("planner:run")  # primary keeps it: delta rounds continue

    client.complete(MESSAGES, [], prompt_cache_key="planner:run")  # primary times out
    assert "planner:run" in primary.released  # provider A's session is gone
    assert fallback.calls[-1] == (MESSAGES, "planner:run")  # B got the whole conversation
    assert client.holds_session("planner:run")  # B's own session, kept while B serves

    clock.now += 61  # the primary will serve next: it holds nothing, so send a snapshot
    assert not client.holds_session("planner:run")
    client.complete(MESSAGES, [], prompt_cache_key="planner:run")
    assert fallback.released == ["planner:run"]  # B's session is dropped on the way back
    assert len(primary.calls) == 3


def test_release_sessions_and_close_reach_every_member() -> None:
    a, b = FakeClient("a"), FakeClient("b")
    client, _ = chain(a, b)
    client.release_sessions("k")
    client.close()
    assert a.released == b.released == ["k"]
    assert a.closed and b.closed


def test_observe_sends_reports_sends_of_every_member() -> None:
    entered: list[str] = []

    def member(name: str) -> FakeClient:
        fake = FakeClient(name)

        @contextmanager
        def observe(on_send: Callable[[], Any]) -> Iterator[None]:
            entered.append(name)
            yield

        fake.observe_sends = observe  # type: ignore[attr-defined]
        return fake

    client, _ = chain(member("a"), member("b"))
    with client.observe_sends(lambda: None):
        pass
    assert entered == ["a", "b"]


# ------------------------------------------------------------------ real clients


def sdk_response(text: str) -> Response:
    return Response.model_validate({
        "id": "resp_test", "object": "response", "created_at": 0, "model": "m",
        "status": "completed", "parallel_tool_calls": True, "tool_choice": "auto",
        "tools": [],
        "output": [{
            "id": "msg", "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}],
        }],
    })


def openai_member(model: str, *results: Any) -> tuple[OpenAICompatClient, Mock]:
    create = Mock(side_effect=results)
    fake = cast(openai.OpenAI, SimpleNamespace(responses=SimpleNamespace(create=create)))
    return OpenAICompatClient(ModelConfig(model=model, max_retries=0), client=fake), create


@pytest.mark.parametrize(
    ("error", "fails_over"),
    [
        (status_error(openai.InternalServerError, 503), True),
        (status_error(openai.RateLimitError, 429), True),
        (openai.APITimeoutError(request=REQUEST), True),
        (openai.APIConnectionError(request=REQUEST), True),
        (status_error(openai.AuthenticationError, 401), False),
        (status_error(openai.BadRequestError, 400), False),
    ],
)
def test_real_openai_client_errors_drive_failover(error: Exception, fails_over: bool) -> None:
    primary, primary_create = openai_member("spark", error)
    fallback, fallback_create = openai_member("basalt", sdk_response("from basalt"))
    events: list[ModelFailover] = []
    client = FailoverModelClient(
        [primary, fallback], ["spark", "basalt"], role="worker", on_failover=events.append
    )
    if fails_over:
        assert client.complete(MESSAGES, []).message.content == "from basalt"
        assert [e.to_provider for e in events] == ["basalt"]
    else:
        with pytest.raises(ModelError):
            client.complete(MESSAGES, [])
        assert events == [] and fallback_create.call_count == 0
    assert primary_create.call_count == 1


def test_real_anthropic_overload_fails_over() -> None:
    def overloaded(request: httpx.Request) -> httpx.Response:
        body = {"type": "error", "error": {"type": "overloaded_error", "message": "busy"}}
        return httpx.Response(529, json=body)

    primary = AnthropicClient(
        ModelConfig(
            base_url="https://api.anthropic.com/v1", model="claude", api_key="sk-ant-test-key",
            api_format="anthropic", reasoning_effort="", max_retries=0,
        ),
        client=httpx.Client(transport=httpx.MockTransport(overloaded)),
        sleep=lambda _s: None,
    )
    fallback, _ = openai_member("basalt", sdk_response("from basalt"))
    events: list[ModelFailover] = []
    client = FailoverModelClient(
        [primary, fallback], ["anthropic", "basalt"], on_failover=events.append
    )
    assert client.complete(MESSAGES, []).message.content == "from basalt"
    assert events[0].reason_code == "server_error"


# ------------------------------------------------------------------ (f) configuration


def write_provider(path: Path, **fields: Any) -> Path:
    document = {
        "schema_version": "provider-1",
        "base_url": "https://provider.example.invalid/v1",
        "model": path.stem,
        "api_key_env": f"{path.stem.upper().replace('-', '_')}_KEY",
        **fields,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


ENV = {"PRIMARY_KEY": "primary-secret", "FB1_KEY": "fb1-secret", "FB2_KEY": "fb2-secret"}


def test_fallback_chain_loads_relative_files_in_order(tmp_path: Path) -> None:
    providers = tmp_path / "providers"
    write_provider(providers / "fb1.json")
    write_provider(providers / "sub" / "fb2.json", reasoning={"effort": "low"})
    primary = write_provider(
        providers / "primary.json",
        fallback_provider_files=["fb1.json", "sub/fb2.json"],
        failover_cooldown_s=30,
    )

    config = load_model_config(primary, ENV, api_key_override="ui-key")

    assert config.api_key == "ui-key"  # the override is the primary's alone
    assert [(f.model, f.api_key) for f in config.fallbacks] == [
        ("fb1", "fb1-secret"),
        ("fb2", "fb2-secret"),
    ]
    assert config.fallbacks[1].provider_file == str(providers / "sub" / "fb2.json")
    assert config.fallbacks[1].reasoning_effort == "low"
    assert config.failover_cooldown_s == 30.0
    assert "secret" not in repr(config)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"fallback_provider_files": []}, "list of 1 to 4"),
        ({"fallback_provider_files": "fb1.json"}, "list of 1 to 4"),
        ({"fallback_provider_files": ["fb1.json"] * 2}, "distinct files"),
        ({"fallback_provider_files": ["primary.json"]}, "distinct files"),
        ({"fallback_provider_files": ["./fb1.json", "fb1.json"]}, "distinct files"),
        ({"fallback_provider_files": [f"f{i}.json" for i in range(5)]}, "list of 1 to 4"),
        ({"fallback_provider_files": ["nested.json"]}, "must not declare"),
        ({"fallback_provider_files": ["missing.json"]}, "missing.json not found"),
        ({"fallback_provider_files": ["nokey.json"]}, "NOKEY_KEY"),
        ({"failover_cooldown_s": 10}, "requires fallback_provider_files"),
        ({"fallback_provider_files": ["fb1.json"], "failover_cooldown_s": -1}, "0 to"),
        ({"fallback_provider_files": ["fb1.json"], "failover_cooldown_s": True}, "0 to"),
    ],
)
def test_invalid_fallback_declarations_are_rejected(
    tmp_path: Path, fields: dict[str, Any], message: str
) -> None:
    write_provider(tmp_path / "fb1.json")
    write_provider(tmp_path / "nokey.json")
    write_provider(tmp_path / "nested.json", fallback_provider_files=["fb1.json"])
    primary = write_provider(tmp_path / "primary.json", **fields)
    with pytest.raises(ConfigError, match=message):
        load_model_config(primary, ENV)


def test_model_config_rejects_malformed_fallbacks() -> None:
    inner = ModelConfig(model="inner")
    with pytest.raises(ConfigError, match="tuple of ModelConfig"):
        ModelConfig(fallbacks=[inner])  # type: ignore[arg-type]
    with pytest.raises(ConfigError, match="fallbacks of its own"):
        ModelConfig(fallbacks=(ModelConfig(fallbacks=(inner,)),))
    with pytest.raises(ConfigError, match="failover_cooldown_s"):
        ModelConfig(failover_cooldown_s=float("nan"))


def test_shipped_provider_files_parse_unchanged() -> None:
    files = sorted((REPO / "providers").glob("*.json"))
    assert files
    for path in files:
        document = json.loads(path.read_text(encoding="utf-8"))
        env = {document.get("api_key_env") or "UNUSED": "test-key"}
        fallback_files = document.get("fallback_provider_files") or []
        for fb in fallback_files:
            fb_doc = json.loads((path.parent / fb).read_text(encoding="utf-8"))
            if fb_doc.get("api_key_env"):
                env[fb_doc["api_key_env"]] = "test-key"
        config = load_model_config(path, env)
        if fallback_files:
            assert len(config.fallbacks) == len(fallback_files)
            continue
        assert config.fallbacks == ()
        assert config.failover_cooldown_s == FAILOVER_COOLDOWN_DEFAULT_S
        assert config == ModelConfig(**{
            name: getattr(config, name)
            for name in ModelConfig.__dataclass_fields__
            if name not in {"fallbacks", "failover_cooldown_s"}
        })


def test_build_model_client_is_pass_through_without_fallbacks(tmp_path: Path) -> None:
    plain = build_model_client(ModelConfig(model="plain"))
    assert type(plain) is OpenAICompatClient

    write_provider(tmp_path / "fb1.json")
    cli = tmp_path / "primary.json"
    cli.write_text(json.dumps({
        "schema_version": "provider-1", "api_format": "claude_cli", "model": "opus",
        "fallback_provider_files": ["fb1.json"],
    }), encoding="utf-8")
    config = load_model_config(cli, ENV)
    events: list[ModelFailover] = []
    client = build_model_client(config, role="planner", on_failover=events.append)
    try:
        assert isinstance(client, FailoverModelClient)
        assert [type(member) for member in client.clients] == [ClaudeCliClient, OpenAICompatClient]
        assert client.role == "planner"
        assert client.resumes_sessions  # conversation hints follow the primary
        assert client.model_config.model == "opus" and not client.model_config.fallbacks
    finally:
        client.close()


def test_planner_json_hint_is_chosen_per_chain_member(tmp_path: Path) -> None:
    write_provider(tmp_path / "local.json")
    openai_primary = write_provider(
        tmp_path / "openai.json",
        base_url="https://api.openai.com/v1",
        fallback_provider_files=["local.json"],
    )
    env = {"OPENAI_KEY": "k1", "LOCAL_KEY": "k2"}
    config = load_model_config(openai_primary, env)
    harness = Harness(HarnessConfig(model=ModelConfig(model="worker"), planner_model=config))
    try:
        planner = harness._planner_model
        assert isinstance(planner, FailoverModelClient) and planner.role == "planner"
        formats = [member._responses._response_format for member in planner.clients]
        assert formats == [{"type": "json_object"}, None]
        assert type(harness._model) is OpenAICompatClient  # worker unchanged
    finally:
        harness.close()


def test_exchange_capture_registers_every_member_key(tmp_path: Path) -> None:
    keys = ["key-" + secrets.token_hex(8), "key-" + secrets.token_hex(8)]
    members = [
        OpenAICompatClient(ModelConfig(model=f"m{i}", api_key=key), capture_transport=True)
        for i, key in enumerate(keys)
    ]
    client = FailoverModelClient(members, ["a", "b"])
    capture = ExchangeCapture(tmp_path)
    ExchangeCapture.bind(client, capture)
    assert set(keys) <= set(capture.keys)
    assert not capture.failed
    client.close()


def test_effective_record_lists_fallback_models_only_for_chains() -> None:
    chain_cfg = ModelConfig(model="spark-high", fallbacks=(ModelConfig(model="basalt"),))
    record: dict[str, Any] = {
        "provider_selections": {"planner": {"file": "p"}, "worker": {"file": "w"}},
        "worker_profile_provider_selections": {},
        "worker_profile_provider_files": {},
    }
    backfill_provider_models(
        record, HarnessConfig(model=ModelConfig(model="worker"), planner_model=chain_cfg)
    )
    assert record["provider_selections"]["planner"]["fallback_models"] == ["basalt"]
    assert "fallback_models" not in record["provider_selections"]["worker"]
