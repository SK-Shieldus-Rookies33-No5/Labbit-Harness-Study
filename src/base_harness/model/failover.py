"""Ordered model-provider failover chain (ENH-11).

`FailoverModelClient` serves one role (planner, worker or judge) from `[primary, *fallbacks]`.
A call goes to the first provider that is not cooling down. When it fails transiently (a
timeout, HTTP 408/429 or a quota limit, HTTP 5xx, a connection or transport error, or any
`ModelError` the client marked retryable after spending its own retries), that provider is
skipped for `cooldown_s` and the same call goes to the next one. A client, auth or request
error (HTTP 400/401/403/404, a context-limit error, an expired deadline, a cancellation) is
raised at once: another provider would not fix the request, and a cancelled run must stop.

Circuit breaker: when every provider not yet tried by a call is cooling down, the one that
failed longest ago is tried once more before the error is raised. A provider that answers is
no longer cooling, so the chain returns to the primary once its cooldown has expired.

Sessions: a resuming client (Claude CLI `--resume`) keeps provider-side sessions per
`prompt_cache_key`. Each client keeps its own sessions, so no session or response ID ever
crosses providers. When a key is served by another provider than the one that served it
before, the previous provider's sessions for that key are released, and `holds_session`
answers for the provider that will serve the next call: the planner then sends a fresh
snapshot instead of a delta that the new provider never saw. A positive check also binds
the next keyed call in that context to the checked session. If the provider changes in
between or during that call, replay the snapshot or require the caller to supply one.

Telemetry: each switch calls `on_failover` with a `ModelFailover` (role, provider labels,
reason code, cooldown). Labels are provider file names or model names, never keys or prompts.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import openai

from base_harness.config import ModelConfig
from base_harness.deadline import DeadlineExceeded, current_deadline, effective_timeout
from base_harness.errors import ModelError, ModelExchangeCaptureError
from base_harness.protocols import (
    ModelClient,
    accepted_model_kwargs,
    complete_model,
    model_holds_session,
    model_replay_rounds,
    model_replays_transcript,
    model_resumes_sessions,
    model_supports_tool_choice_none,
    observe_model_sends,
    release_model_sessions,
)
from base_harness.types import Message, ModelResponse

__all__ = [
    "FAILOVER_EVENT",
    "FailoverModelClient",
    "ModelFailover",
    "failover_reason",
    "model_members",
    "provider_label",
]

FAILOVER_EVENT = "model_failover"
# Reason codes are a log contract: do not rename them.
REASON_TIMEOUT = "timeout"
REASON_RATE_LIMITED = "rate_limited"
REASON_SERVER_ERROR = "server_error"
REASON_CONNECTION_ERROR = "connection_error"
REASON_TRANSIENT_ERROR = "transient_error"

_logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ModelFailover:
    """One switch of a role's chain from a failed provider to the next one."""

    role: str
    from_provider: str
    to_provider: str
    reason_code: str
    cooldown_seconds: float

    def as_event(self) -> dict[str, Any]:
        return {
            "event": FAILOVER_EVENT,
            "role": self.role,
            "from_provider": self.from_provider,
            "to_provider": self.to_provider,
            "reason_code": self.reason_code,
            "cooldown_seconds": self.cooldown_seconds,
        }


def _log_failover(failover: ModelFailover) -> None:
    _logger.warning("%s %s", FAILOVER_EVENT, failover.as_event())


def _chain(exc: BaseException) -> Iterator[BaseException]:
    """`exc` and its causes; `raise ... from None` still keeps the original as context."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


class _SendRefused(openai.OpenAIError):
    """Carry an observer veto past SDK and adapter retry handlers, even for timeouts."""

    def __init__(self, reason: Exception) -> None:
        super().__init__("Send refused")
        self.reason = reason


def failover_reason(exc: BaseException) -> str | None:
    """The reason code when `exc` should move a call to the next provider, else None."""
    if isinstance(exc, ModelExchangeCaptureError) or isinstance(exc.__context__, _SendRefused):
        return None
    if isinstance(exc, ModelError) and type(exc) is not ModelError and not exc.retryable:
        # Typed non-retryable errors: context limit, exhausted deadline (DeadlineExceeded).
        return None
    for error in _chain(exc):
        if isinstance(error, (TimeoutError, httpx.TimeoutException, openai.APITimeoutError)):
            return REASON_TIMEOUT
        status = getattr(error, "status_code", None)
        if type(status) is int:
            if status == 408:
                return REASON_TIMEOUT
            if status == 429:
                return REASON_RATE_LIMITED  # also a non-retryable quota/plan limit
            if status >= 500:
                return REASON_SERVER_ERROR
            return None  # 400/401/403/404 and other client errors: the request is wrong
        if isinstance(error, (ConnectionError, httpx.TransportError, openai.APIConnectionError)):
            return REASON_CONNECTION_ERROR
    if isinstance(exc, ModelError) and exc.retryable:
        return REASON_TRANSIENT_ERROR
    return None


def provider_label(config: ModelConfig) -> str:
    """A non-secret provider name: the provider file's stem, else the model name."""
    return Path(config.provider_file).stem if config.provider_file else config.model


def model_members(model: Any) -> tuple[Any, ...]:
    """The provider clients behind `model`: a chain's members, else `model` itself."""
    return model.clients if isinstance(model, FailoverModelClient) else (model,)


def _deadline_spent() -> bool:
    deadline = current_deadline()
    return deadline is not None and deadline.insufficient()


def _wait_for_retry(delay: float, sleep: Callable[[float], None]) -> None:
    """Wait outside exception handlers so cancellation never inherits a provider fault."""
    deadline = current_deadline()
    if deadline is not None:
        remaining = deadline.remaining()
        if remaining is not None and remaining <= delay:
            raise DeadlineExceeded(f"{deadline.label} deadline leaves no time to retry")
        # The owner can expire a deadline while we sleep.
        while sleep is time.sleep and delay > 0.1:
            sleep(0.1)
            delay -= 0.1
            effective_timeout(None)
    sleep(delay)
    effective_timeout(None)


@dataclass(frozen=True, slots=True)
class _Session:
    provider: int
    history: tuple[Message, ...] | None = None
    generation: object = field(default_factory=object)

    def snapshot(self, messages: Sequence[Message]) -> tuple[Message, ...] | None:
        """A full transcript already includes the previous request. Append only pure deltas."""
        if self.history is None:
            return None
        incoming = tuple(messages)
        previous = self.history[:-1]
        if incoming == previous or incoming[: len(self.history)] == self.history:
            return incoming
        if incoming and (incoming[0].role == "system" or incoming[:1] == previous[:1]):
            # A rewritten snapshot cannot safely be merged with the previous instructions.
            return None
        return self.history + incoming


class FailoverModelClient:
    """A `ModelClient` over an ordered provider chain; see the module docstring."""

    def __init__(
        self,
        clients: Sequence[ModelClient],
        labels: Sequence[str],
        *,
        role: str = "",
        cooldown_s: float = 60.0,
        on_failover: Callable[[ModelFailover], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if len(clients) < 2 or len(labels) != len(clients):
            raise ValueError("a failover chain needs two or more clients, one label each")
        self._clients = tuple(clients)
        self._labels = tuple(labels)
        self.role = role
        self._cooldown_s = cooldown_s
        self._on_failover = on_failover or _log_failover
        self._clock = clock
        # Shared by concurrent workers: the breaker state and the key -> serving index map.
        self._lock = threading.Lock()
        self._failed_at: list[float | None] = [None] * len(clients)
        # Keys served last by a provider other than the primary (bounded by keys in failover).
        self._served: dict[str, int] = {}
        # A pending check keeps only a generation token, never the conversation itself.
        self._sessions: OrderedDict[str, _Session] = OrderedDict()
        self._checked: ContextVar[dict[str, object] | None] = ContextVar(
            "checked_sessions", default=None
        )

    # ---------------------------------------------------------------- chain state
    @property
    def clients(self) -> tuple[ModelClient, ...]:
        return self._clients

    def _cooling(self, index: int, now: float) -> bool:
        failed = self._failed_at[index]
        return failed is not None and now - failed < self._cooldown_s

    def _pick(self, tried: set[int], last_resort: bool) -> tuple[int, bool] | None:
        """Next provider to try: `(index, is_last_resort)`, or None when the call must fail."""
        with self._lock:
            now = self._clock()
            untried = [i for i in range(len(self._clients)) if i not in tried]
            for index in untried:
                if not self._cooling(index, now):
                    return index, False
            if not untried or last_resort:
                return None
            return min(untried, key=lambda i: self._failed_at[i] or 0.0), True

    def _preferred(self) -> int:
        picked = self._pick(set(), False)
        return picked[0] if picked is not None else 0

    def _serve(self, index: int, prompt_cache_key: str | None) -> None:
        """Release the previous provider's sessions when `prompt_cache_key` changes provider."""
        if prompt_cache_key is None:
            return
        with self._lock:
            previous = self._served.pop(prompt_cache_key, 0)
            if index:
                self._served[prompt_cache_key] = index
        if previous != index:
            release_model_sessions(self._clients[previous], prompt_cache_key)

    def _remember(self, key: str, session: _Session) -> None:
        """Called with the state lock held. Eviction forces a fresh snapshot on a switch."""
        self._sessions[key] = session
        self._sessions.move_to_end(key)
        if len(self._sessions) > 64:
            self._sessions.popitem(last=False)

    def _checked_session(self, key: str | None) -> _Session | None:
        if key is None or key not in (self._checked.get() or {}):
            return None
        checked = dict(self._checked.get() or {})
        generation = checked.pop(key)
        self._checked.set(checked)
        with self._lock:
            session = self._sessions.get(key)
            if session is None or session.generation is not generation:
                raise ModelError("Session changed; a fresh conversation snapshot is required")
        return session

    # ---------------------------------------------------------------- ModelClient
    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse:
        session = self._checked_session(prompt_cache_key)
        snapshot = session.snapshot(messages) if session else messages
        tried: set[int] = set()
        picked = self._pick(tried, False)
        assert picked is not None  # nothing tried yet: a provider is always available
        index, last_resort = picked
        while True:
            tried.add(index)
            if (
                session is not None
                and prompt_cache_key is not None
                and (
                    session.provider != index
                    or not model_holds_session(self._clients[index], prompt_cache_key)
                )
            ):
                if snapshot is None:
                    raise ModelError("Provider switch requires a fresh conversation snapshot")
                messages = snapshot
            self._serve(index, prompt_cache_key)
            try:
                result = complete_model(
                    self._clients[index],
                    messages,
                    tools,
                    tool_choice=tool_choice,
                    prompt_cache_key=prompt_cache_key,
                )
            except Exception as exc:
                reason = failover_reason(exc)
                if reason is None:
                    raise
                with self._lock:
                    self._failed_at[index] = self._clock()
                picked = None if _deadline_spent() else self._pick(tried, last_resort)
                if picked is None:
                    raise
                if snapshot is None:
                    raise ModelError(
                        "Provider switch requires a fresh conversation snapshot"
                    ) from None
                self._on_failover(
                    ModelFailover(
                        role=self.role,
                        from_provider=self._labels[index],
                        to_provider=self._labels[picked[0]],
                        reason_code=reason,
                        cooldown_seconds=self._cooldown_s,
                    )
                )
                index, last_resort = picked[0], last_resort or picked[1]
                continue
            with self._lock:
                self._failed_at[index] = None
                if prompt_cache_key is not None:
                    self._sessions.pop(prompt_cache_key, None)
                    if model_resumes_sessions(self._clients[index]):
                        history = (*snapshot, result.message) if snapshot is not None else None
                        self._remember(prompt_cache_key, _Session(index, history))
            return result

    def close(self) -> None:
        self._checked.set(None)
        with self._lock:
            self._sessions.clear()
        with ExitStack() as stack:
            for client in self._clients:
                close = getattr(client, "close", None)
                if callable(close):
                    stack.callback(close)

    # ---------------------------------------------------------------- capabilities
    # Conversation-shape hints follow the primary; every member still enforces its own request
    # shape, and a provider switch is visible through `holds_session`.
    @property
    def model_config(self) -> Any:
        return getattr(self._clients[0], "model_config", None)

    @property
    def supports_tool_choice_none(self) -> bool:
        return model_supports_tool_choice_none(self._clients[0])

    @property
    def resumes_sessions(self) -> bool:
        return model_resumes_sessions(self._clients[0])

    @property
    def replays_transcript(self) -> bool:
        return model_replays_transcript(self._clients[0])

    @property
    def replay_rounds(self) -> int | None:
        return model_replay_rounds(self._clients[0])

    def holds_session(self, prompt_cache_key: str) -> bool:
        """Whether the provider that would serve the next call keeps this key's session."""
        index = self._preferred()
        with self._lock:
            served = self._served.get(prompt_cache_key, 0)
        client = self._clients[index]
        held = (
            served == index
            and (not self.resumes_sessions or model_resumes_sessions(client))
            and model_holds_session(client, prompt_cache_key)
        )
        checked = dict(self._checked.get() or {})
        checked.pop(prompt_cache_key, None)
        if held and model_resumes_sessions(client):
            with self._lock:
                if self._served.get(prompt_cache_key, 0) != index:
                    held = False
                else:
                    session = self._sessions.get(prompt_cache_key)
                    if session is None or session.provider != index:
                        session = _Session(index)
                        self._remember(prompt_cache_key, session)
                    checked[prompt_cache_key] = session.generation
        self._checked.set(checked)
        return held

    def release_sessions(self, prompt_cache_key: str) -> None:
        checked = dict(self._checked.get() or {})
        checked.pop(prompt_cache_key, None)
        self._checked.set(checked)
        with self._lock:
            self._sessions.pop(prompt_cache_key, None)
            self._served.pop(prompt_cache_key, None)
        for client in self._clients:
            release_model_sessions(client, prompt_cache_key)

    @contextmanager
    def observe_sends(self, on_send: Callable[[], Any]) -> Iterator[None]:
        """Each member reports its own sends, so every send of the chain is reported once."""
        with ExitStack() as stack:
            for client in self._clients:
                stack.enter_context(observe_model_sends(client, on_send))
            yield

    def estimate_payload_bytes(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> int | None:
        client = self._clients[self._preferred()]
        fn = getattr(client, "estimate_payload_bytes", None)
        if not callable(fn):
            return None
        kwargs = accepted_model_kwargs(
            fn, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )
        return fn(messages, tools, **kwargs)
