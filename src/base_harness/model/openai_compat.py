"""Synchronous OpenAI Responses client implementing the harness model contract."""

from __future__ import annotations

import copy
import json
import math
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock
from typing import Any

import httpx2
import openai
from httpx2._decoders import SUPPORTED_DECODERS, DeflateDecoder, GZipDecoder, MultiDecoder

from base_harness.config import ModelConfig
from base_harness.deadline import DeadlineExceeded, current_deadline, effective_timeout
from base_harness.errors import (
    ConfigError,
    ModelContextLimitError,
    ModelError,
    ModelExchangeCaptureError,
)
from base_harness.model import openai_oauth
from base_harness.model.exchanges import LogicalCall, active_call
from base_harness.model.responses import _CONTEXT_LIMIT_CODES, ResponsesAdapter
from base_harness.types import Message, ModelResponse

_CONTEXT_LIMIT_MESSAGES = (
    "context_length_exceeded",
    "maximum context length",
    "context length exceeded",
    "exceeds the context window",
    "prompt is too long",
    "input is too long",
)


def _api_error_code(exc: openai.APIError) -> str | None:
    body = exc.body if isinstance(exc.body, dict) else {}
    error = body.get("error")
    nested_code = error.get("code") if isinstance(error, dict) else None
    generic_code = None
    for value in (exc.code, nested_code, body.get("code")):
        if isinstance(value, str) and (code := value.strip().lower()):
            if code != "invalid_request_error":
                return code
            generic_code = code
    return generic_code


# The ChatGPT plan (or this app's share of it) is used up: waiting out a backoff does not help.
_PLAN_LIMIT_CODE = "subscription_sharing_usage_limit_exceeded"
_PLAN_USAGE_URL = "https://chatgpt.com/settings/usage"

# What the SDK client is constructed with under auth_mode "openai_oauth". Every request
# replaces it with the current access token, so this is never a usable credential.
_OAUTH_PLACEHOLDER_KEY = "openai-oauth-token-is-set-per-request"


# The send observer of the current context (`OpenAICompatClient.observe_sends`): the client it
# belongs to and the callback. Scoped to one client, so a request another client sends in the
# same context (a tool's own model, say) is never counted as this client's.
_send_observer: ContextVar[tuple[object, Callable[[], Any]] | None] = ContextVar(
    "openai_compat_send_observer", default=None
)

# The handoff check of the send in progress (see `OpenAICompatClient.observe_sends`): the HTTP
# client it is scoped to (the sending OpenAICompatClient's) and the check, run by that client's
# transport wrapper (`_HandoffTransport`) right before a request is handed to the transport.
# Every OpenAICompatClient send sets it for its own SDK call (None when it has no gate), so a
# separate client sending inside another client's send never runs that send's check, even
# when both share one SDK client.
_handoff_check: ContextVar[tuple[object, Callable[[], None]] | None] = ContextVar(
    "openai_compat_handoff_check", default=None
)


class _CaptureAbort(openai.OpenAIError):
    """The SDK propagates OpenAIErrors without treating them as connection failures."""


class _HandoffRefused(openai.OpenAIError):
    """The send's handoff check refused it: nothing was handed to the transport.

    An OpenAIError, so the SDK propagates it unwrapped and never retries it; `_send` re-raises
    the check's own exception."""

    def __init__(self, reason: Exception) -> None:
        super().__init__(str(reason))
        self.reason = reason


def _hand_off(http_client: object) -> None:
    """Run the handoff check of the send in progress, if `http_client` is the one it is scoped
    to, right before the transport."""
    scoped = _handoff_check.get()
    if scoped is None or scoped[0] is not http_client:
        return
    try:
        scoped[1]()
    except Exception as exc:
        raise _HandoffRefused(exc) from None


class _HandoffTransport(httpx2.BaseTransport):
    """The transport `ExchangeHTTPClient` selected for one request, behind the handoff check.

    The check runs inside `handle_request`, after the transport was selected and the request
    was built and recorded: nothing that happens before it (transport selection included) can
    hand a request over that the check would refuse. A refusal raises before the wrapped
    transport is called."""

    def __init__(self, client: object, transport: httpx2.BaseTransport) -> None:
        self._client = client
        self._transport = transport

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        _hand_off(self._client)
        return self._transport.handle_request(request)

    def close(self) -> None:
        self._transport.close()


def _incomplete_decoding(response: httpx2.Response, decoded_bytes: int) -> bool:
    decoder = getattr(response, "_decoder", None)
    decoders = decoder.children if isinstance(decoder, MultiDecoder) else [decoder]
    return bool(response.num_bytes_downloaded or decoded_bytes) and any(
        isinstance(child, (GZipDecoder, DeflateDecoder))
        and not child.decompressor.decompressor.eof
        for child in decoders
    )


def _observe_response(response: httpx2.Response, call: LogicalCall) -> None:
    """Record the normal HTTPX read before its bytes or exception reach the SDK."""
    read = response.read
    iter_bytes = response.iter_bytes
    original_iter_bytes = response.__dict__.get("iter_bytes")
    original_read = response.__dict__.get("read")
    status = response.status_code
    encoding = response.headers.get("content-encoding")
    unsupported = any(
        coding.strip().lower() not in SUPPORTED_DECODERS
        for coding in response.headers.get_list("content-encoding", split_commas=True)
    )

    def record_read() -> bytes:
        observed = 0
        reading_stream = not response.is_stream_consumed

        def count_bytes(chunk_size=None):
            nonlocal observed
            for chunk in iter_bytes(chunk_size):
                observed += len(chunk)
                yield chunk

        response.iter_bytes = count_bytes
        try:
            try:
                body = read()
            except Exception as exc:
                state = (
                    "decoding_failed" if isinstance(exc, httpx2.DecodingError) else "interrupted"
                )
                call.response(
                    state,
                    status,
                    encoding,
                    observed_bytes=None if unsupported else (observed or None),
                    wire_bytes=response.num_bytes_downloaded or None,
                    encoding_observation="unsupported" if unsupported else None,
                )
                raise
            observation = None
            if unsupported:
                observation = "unsupported"
            elif _incomplete_decoding(response, len(body)):
                observation = "incomplete"
            call.response(
                "received",
                status,
                encoding,
                body,
                wire_bytes=response.num_bytes_downloaded if reading_stream else None,
                encoding_observation=observation,
            )
            return body
        except ModelExchangeCaptureError:
            raise _CaptureAbort() from None
        finally:
            if original_iter_bytes is None:
                del response.iter_bytes
            else:
                response.iter_bytes = original_iter_bytes
            if original_read is None:
                del response.read
            else:
                response.read = original_read

    response.read = record_read


def _requests_stream(body: bytes) -> bool:
    """Return True when the JSON request body explicitly sets stream=True."""
    try:
        parsed = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return False
    return isinstance(parsed, dict) and parsed.get("stream") is True


class ExchangeHTTPClient(openai.DefaultHttpxClient):
    """Observe every send, including SDK retries and redirects on mounted transports."""

    def _transport_for_url(self, url: httpx2.URL) -> httpx2.BaseTransport:
        # Every request is handed over through the handoff check (also on mounted transports):
        # the check is the last step before the selected transport, never before its selection.
        return _HandoffTransport(self, super()._transport_for_url(url))

    def _send_single_request(self, request: httpx2.Request) -> httpx2.Response:
        call = active_call.get()
        if call is None:
            return super()._send_single_request(request)
        try:
            body = b""
            try:
                body = request.read()
                call.request(body)
            except (ValueError, TypeError, RecursionError, httpx2.HTTPError):
                call.capture.fail()
            call.capture.check()
            try:
                # The selected transport runs the handoff check last; a refusal sends nothing
                # (the attempt is recorded as not_received, like any send that failed before a
                # response).
                response = super()._send_single_request(request)
            except Exception:
                call.response("not_received")
                raise
            _observe_response(response, call)
            if (
                "text/event-stream" in response.headers.get("content-type", "").lower()
                or _requests_stream(body)
            ):
                # A streamed body is never `read()` by the SDK; read it here so the exchange
                # is recorded whole (even when a gateway omits Content-Type on SSE streams).
                # The SDK then iterates the buffered events.
                response.read()
            return response
        except ModelExchangeCaptureError:
            raise _CaptureAbort() from None


class OpenAICompatClient:
    """Call the Responses API with bounded retries and normalized results."""

    def __init__(
        self,
        config: ModelConfig,
        *,
        client: openai.OpenAI | None = None,
        sleep: Callable[[float], None] = time.sleep,
        response_format: Mapping[str, Any] | None = None,
        capture_transport: bool = False,
        access_token: Callable[[], str] | None = None,
    ) -> None:
        """An injected SDK client remains owned by its caller.

        An optional response_format hint is translated to Responses text.format for
        tool-free requests. Callers must still validate returned content.

        With `config.auth_mode == "openai_oauth"` no API key is used: `access_token`
        (default: the saved ChatGPT sign-in, refreshed when due) is called before every
        request, and once here so a missing sign-in fails as a ConfigError before any work.
        """
        if response_format is not None and (
            not isinstance(response_format, Mapping) or not response_format
        ):
            raise ValueError("response_format must be a nonempty mapping")
        self._config = config
        self._oauth = config.auth_mode == "openai_oauth"
        self._access_token = access_token or openai_oauth.get_access_token
        self._tokens: set[str] = set()
        self._current_token = ""
        self._token_lock = Lock()
        if self._oauth:
            try:
                self._bearer()
            except ModelError as exc:
                raise ConfigError(str(exc)) from None
        self._owns_client = client is None
        self._client = (
            client
            if client is not None
            else openai.OpenAI(
                base_url=config.base_url,
                api_key=_OAUTH_PLACEHOLDER_KEY if self._oauth else config.api_key,
                timeout=config.timeout_s,
                max_retries=0,
                **({"http_client": ExchangeHTTPClient()} if capture_transport else {}),
            )
        )
        self._sleep = sleep
        self._responses = ResponsesAdapter(config, copy.deepcopy(response_format))

    def close(self) -> None:
        """Close the SDK client only when this instance created it."""
        if self._owns_client:
            self._client.close()

    @property
    def model_config(self) -> ModelConfig:
        return self._config

    @property
    def supports_tool_choice_none(self) -> bool:
        return self._config.supports_tool_choice_none

    @property
    def replays_transcript(self) -> bool:
        """Opted in to the planner's cross-round transcript replay (`cross_round_delta`)."""
        return self._config.cross_round_delta

    @property
    def replay_rounds(self) -> int | None:
        """Rounds one snapshot may be extended by, when transcript replay is on."""
        config = self._config
        return config.cross_round_delta_rounds if config.cross_round_delta else None

    def estimate_payload_bytes(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> int:
        return self._responses.estimate_payload_bytes(
            messages, tools, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )

    @property
    def can_capture_exchanges(self) -> bool:
        return (
            type(self._client) is openai.OpenAI
            and type(self._client._client) is ExchangeHTTPClient
            and isinstance(self._client.api_key, str)
        )

    @property
    def exchange_api_key(self) -> str:
        if self._oauth:
            with self._token_lock:
                return self._current_token
        return self._client.api_key

    def _bearer(self) -> str:
        """The access token for the next request, registered for redaction before use."""
        try:
            token = self._access_token()
        except openai_oauth.OAuthError as exc:
            raise ModelError(str(exc), retryable=exc.retryable) from None
        if not isinstance(token, str) or not token:
            raise ModelError("OpenAI OAuth access token is unavailable")
        with self._token_lock:
            self._current_token = token
            self._tokens.add(token)
        if (call := active_call.get()) is not None:
            call.capture.add_keys((token,))
        return token

    @contextmanager
    def observe_sends(self, on_send: Callable[[], Any]) -> Iterator[None]:
        """Call `on_send` once per request this client sends while the context is open.

        "Sent" means handed to the SDK's HTTP transport: after the deadline preflight
        (`_request_options`) and, under OAuth, after the access token was obtained. Each attempt
        of the bounded retry in `complete` is one send; a refused preflight, a token that could
        not be obtained, or a deadline that ends during a backoff sends nothing further. The SDK
        client this instance builds has `max_retries=0`, so a send is one HTTP request (an
        injected SDK client that retries on its own is not observed per retry). Only sends by
        this instance, in this thread or context, are reported. `on_send` runs before the
        request is handed over; an exception it raises propagates and nothing is sent.

        `on_send` may return a gate: a context manager the whole SDK call of that send runs
        inside. What entering it returns, when callable, is the handoff check: the HTTP send
        wrapper (`ExchangeHTTPClient`) calls it inside the selected transport, right before each
        request is handed over (after the transport was selected and the request was built and
        recorded). An exception it raises propagates from `complete` as it is, unretried, and
        nothing is handed over. The check is scoped to this client's HTTP client and to its own
        send: a separate client sending meanwhile in the same context never runs it. A plain
        SDK HTTP client (not `ExchangeHTTPClient`) never calls the check; the gate still spans
        the SDK call.
        """
        token = _send_observer.set((self, on_send))
        try:
            yield
        finally:
            _send_observer.reset(token)

    @contextmanager
    def _sending(self) -> Iterator[None]:
        """Report the send to this client's observer and run it inside the observer's gate."""
        observer = _send_observer.get()
        gate = observer[1]() if observer is not None and observer[0] is self else None
        if gate is None:
            # This send runs no check, in particular not that of an enclosing send of another
            # client (a nested client's request is never refused by the outer client's gate).
            token = _handoff_check.set(None)
            try:
                yield
            finally:
                _handoff_check.reset(token)
            return
        with gate as check:
            http_client = getattr(self._client, "_client", None)
            token = _handoff_check.set(
                (http_client, check) if callable(check) and http_client is not None else None
            )
            try:
                yield
            except _HandoffRefused as refused:
                raise refused.reason from None
            finally:
                _handoff_check.reset(token)

    def _send(self, payload: dict[str, Any]) -> Any:
        options = self._request_options(payload)
        if not self._oauth:
            with self._sending():
                return self._client.responses.create(**options)
        # Asked for on every attempt, so a token that expired mid-run is refreshed here.
        headers = {"Authorization": f"Bearer {self._bearer()}"}
        with self._sending():
            return self._responses.completed(
                self._client.responses.create(**options, extra_headers=headers)
            )

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse:
        """Send one request; the keyword options default to the historical payload.

        tool_choice="none" keeps `tools` on the wire only for providers configured with
        supports_tool_choice_none. prompt_cache_key overrides config.prompt_cache_key.
        """
        payload = self._responses.payload(
            messages, tools, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )
        started = time.monotonic()
        for attempt in range(self._config.max_retries + 1):
            try:
                response = self._send(payload)
                return self._responses.normalize(response, time.monotonic() - started)
            except _CaptureAbort:
                raise ModelExchangeCaptureError() from None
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
                if _api_error_code(exc) == _PLAN_LIMIT_CODE:
                    raise ModelError(
                        f"{self._error_text(exc)} (ChatGPT plan usage limit reached; see "
                        f"{_PLAN_USAGE_URL})",
                        retryable=False,
                    ) from exc
                if attempt == self._config.max_retries:
                    raise ModelError(self._error_text(exc), retryable=True) from exc
                self._backoff(attempt, exc)
            except openai.APIError as exc:
                message = self._error_text(exc)
                status = getattr(exc, "status_code", None)
                if status == 401 and self._oauth:
                    message += (
                        " (if the ChatGPT sign-in was revoked, run "
                        f"'{openai_oauth.LOGIN_COMMAND}')"
                    )
                if status == 408:
                    if attempt == self._config.max_retries:
                        raise ModelError(message, retryable=True) from exc
                    self._backoff(attempt, exc)
                    continue
                if status not in {401, 403, 404, 429} and not (
                    isinstance(status, int) and status >= 500
                ):
                    code = _api_error_code(exc)
                    provider_message = exc.message.lower()
                    if code in _CONTEXT_LIMIT_CODES or (
                        (isinstance(exc, openai.BadRequestError) or status == 400)
                        and code in {None, "invalid_request_error"}
                        and any(pattern in provider_message for pattern in _CONTEXT_LIMIT_MESSAGES)
                    ):
                        raise ModelContextLimitError(message, provider_code=code) from None
                raise ModelError(message, retryable=False) from exc
        raise ModelError("max_retries must be nonnegative")

    def _error_text(self, exc: openai.APIError) -> str:
        text = str(exc)
        keys = {self._config.api_key}
        if isinstance(key := getattr(self._client, "api_key", None), str) and key:
            keys.add(key)
        with self._token_lock:
            keys.update(self._tokens)
        if (call := active_call.get()) is not None:
            keys.update(call.capture.redaction_keys)
        for key in sorted(filter(None, keys), key=len, reverse=True):
            text = text.replace(key, "[redacted]")
        return text

    def _request_options(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Payload plus a per-request `timeout` when an ambient deadline clips it.

        timeout = min(provider timeout_s, deadline request cap, remaining phase time). Raises
        DeadlineExceeded (a ModelError) when no time remains. Without a deadline scope, or when
        the provider timeout is already the smallest, the SDK client's own timeout applies.
        """
        options = payload
        if "access_programs" in payload:
            options = {k: v for k, v in payload.items() if k != "access_programs"}
            extra_body = dict(options.get("extra_body") or {})
            extra_body["access_programs"] = payload["access_programs"]
            options["extra_body"] = extra_body
        timeout = effective_timeout(self._config.timeout_s)
        if timeout is None or timeout >= self._config.timeout_s:
            return options
        return {**options, "timeout": timeout}

    def _backoff(self, attempt: int, exc: Exception | None = None) -> None:
        base = float(self._config.retry_backoff_base_s)
        cap = float(self._config.retry_backoff_max_s)
        delay = min(base * (2.0**attempt), cap)
        retry_after = _retry_after_seconds(exc)
        if retry_after is not None:
            delay = min(max(delay, retry_after), cap)
        deadline = current_deadline()
        if deadline is not None:
            remaining = deadline.remaining()
            if remaining is not None and remaining <= delay:
                raise DeadlineExceeded(f"{deadline.label} deadline leaves no time to retry")
        self._sleep(delay)


def _retry_after_seconds(exc: Exception | None) -> float | None:
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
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
