"""Adapter contracts at provider switches, HTTP boundaries and incomplete replies."""

from __future__ import annotations

import gzip
import json
from contextlib import contextmanager
from contextvars import copy_context
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import httpx2
import openai
import pytest
from test_anthropic_client import Recorder, client_for, config, ok, reply
from test_model_failover import Clock, FakeClient, chain, sdk_response
from test_model_responses import fake_client, function, response, text
from test_openai_oauth import OAUTH_PRESET, completed
from test_private_model_exchanges import model as transport_model

from base_harness.config import ModelConfig, load_model_config
from base_harness.deadline import Deadline, DeadlineExceeded, deadline_scope
from base_harness.errors import ModelContextLimitError, ModelError, ModelExchangeCaptureError
from base_harness.model import AnthropicClient, FailoverModelClient, OpenAICompatClient
from base_harness.model import openai_compat as compat
from base_harness.model.exchanges import ExchangeCapture, read_exchanges
from base_harness.types import Message, ToolCall

USER = [Message("user", "go")]


def member(name, create, **kwargs):
    sdk = SimpleNamespace(responses=SimpleNamespace(create=create))
    return OpenAICompatClient(ModelConfig(model=name, max_retries=1), client=sdk, **kwargs)


@pytest.mark.parametrize("fail", [False, True])
def test_all_sends_in_openai_chain(fail):
    trace = []

    def send(**options):
        trace.append(options["model"])
        if fail and options["model"] == "a":
            raise openai.APITimeoutError(request=httpx.Request("POST", "https://a.invalid"))
        return sdk_response("ok")

    a, b = (member(name, send, sleep=lambda _: None) for name in "ab")
    model = FailoverModelClient([a, b], ["a", "b"])
    with model.observe_sends(lambda: trace.append("observe")):
        model.complete(USER, [])
    expected = ["observe", "a"]
    assert trace == (expected * 2 + ["observe", "b"] if fail else expected)


@pytest.mark.parametrize("stop", [ModelError("cancelled"), TimeoutError("cancelled")])
def test_nested_send_refusal_and_restore(stop):
    sent = Mock(return_value=sdk_response("ok"))
    a, b = member("a", sent), member("b", sent)
    model = FailoverModelClient([a, b], ["a", "b"])
    seen = []
    with a.observe_sends(lambda: seen.append("a")):
        with model.observe_sends(Mock(side_effect=stop)), pytest.raises(type(stop)) as error:
            model.complete(USER, [])
        assert error.value is stop
        sent.assert_not_called()
        a.complete(USER, [])
        b.complete(USER, [])
    assert seen == ["a"]


@pytest.mark.parametrize("switch", ["during", "before", "none"])
def test_session_delta_stays_with_its_owner(switch):
    a, b = FakeClient("a"), FakeClient("b")
    model, _ = chain(a, b)
    base = [
        Message("system", "instructions"),
        *USER,
        Message("assistant", "", (ToolCall("id", "inspect", {}),)),
        Message("tool", "result", tool_call_id="id"),
    ]
    first = model.complete(base, [], prompt_cache_key="session")
    assert model.holds_session("session")
    if switch != "none":
        a.script.append(TimeoutError())
    if switch == "before":
        model.complete(USER, [])
    delta = [Message("user", "next")]
    model.complete(delta, [], prompt_cache_key="session")
    if switch == "none":
        assert not b.calls
        assert a.calls[-1] == (delta, "session")
    else:
        assert b.calls[-1] == ([*base, first.message, *delta], "session")


def test_external_session_without_history_blocks_switch():
    a, b = FakeClient("a", TimeoutError()), FakeClient("b")
    a.sessions.add("other")
    model, events = chain(a, b)
    assert model.holds_session("other")
    with pytest.raises(ModelError, match="snapshot"):
        model.complete(USER, [], prompt_cache_key="other")
    assert not b.calls and not a.released and not events


def test_backoff_cancellation_does_not_inherit_transient_failure():
    cancelled = ModelError("cancelled")
    timeout = openai.APITimeoutError(request=httpx.Request("POST", "https://a.invalid"))
    create = Mock(side_effect=timeout)
    a = member("a", create, sleep=Mock(side_effect=cancelled))
    b = FakeClient("b")
    with pytest.raises(ModelError) as error:
        FailoverModelClient([a, b], ["a", "b"]).complete(USER, [])
    assert error.value is cancelled
    assert create.call_count == 1 and not b.calls


def oauth_config(**kwargs):
    return replace(load_model_config(OAUTH_PRESET, {}), max_retries=0, **kwargs)


@pytest.mark.parametrize("elapsed", [4, 5])
def test_oauth_and_gate_share_one_timeout(elapsed):
    clock = Clock()

    def token():
        clock.now += elapsed
        return "current"

    fake, create = fake_client([])
    model = OpenAICompatClient(oauth_config(), client=fake, access_token=token)
    with deadline_scope(Deadline.after(5, clock=clock)), pytest.raises(ModelError) as error:
        model.complete(USER, [])
    if elapsed == 5:
        assert isinstance(error.value, DeadlineExceeded)
        create.assert_not_called()
    else:
        assert create.call_args.kwargs["timeout"] == 1


class Body(httpx.SyncByteStream):
    closed = False

    def __init__(self, clock=None):
        self.clock = clock

    def __iter__(self):
        if self.clock:
            self.clock.now += 3
            yield json.dumps(reply()).encode()
            return
        raise httpx.ReadTimeout("disconnected")

    def close(self):
        self.closed = True


def test_anthropic_headers_consume_read_budget(monkeypatch):
    clock = Clock()
    body = Body(clock)
    monkeypatch.setattr("base_harness.model.anthropic.time.monotonic", clock)

    def headers(request):
        clock.now += 4
        return httpx.Response(200, stream=body)

    with httpx.Client(transport=httpx.MockTransport(headers)) as http:
        model = AnthropicClient(config(timeout_s=5), client=http)
        with deadline_scope(Deadline.after(5, clock=clock)), pytest.raises(DeadlineExceeded):
            model.complete(USER, [])
    assert body.closed


@pytest.mark.parametrize(
    "status,reason",
    [
        (400, None),
        (401, None),
        (429, "rate_limited"),
        (503, "server_error"),
        (200, "timeout"),
    ],
)
def test_body_failure_preserves_status_and_attempts(tmp_path, status, reason):
    compressed = status in (429, 503)
    replies = [
        httpx.Response(
            status, stream=Body(), headers={"content-encoding": "gzip"} if compressed else {}
        )
        for _ in range(2)
    ]
    # Force a decoder error before EOF for compressed error responses.
    if compressed:
        for item in replies:
            item.stream = httpx.ByteStream(b"invalid gzip")
    rec = Recorder(*replies)
    a = client_for(rec, cfg=config(max_retries=1), capture_transport=True)
    fallback = client_for(Recorder(ok()), capture_transport=True)
    events = []
    model = FailoverModelClient([a, fallback], ["a", "b"], on_failover=events.append)
    audited = ExchangeCapture.bind(model, ExchangeCapture(tmp_path))
    if reason:
        assert audited.complete(USER, []).message.content == "ok"
    else:
        with pytest.raises(ModelError, match=str(status)):
            audited.complete(USER, [])
    assert len(rec.requests) == (2 if reason else 1)
    assert [e.reason_code for e in events] == ([reason] if reason else [])
    assert all(item.is_closed for item in replies[: len(rec.requests)])
    rows = read_exchanges(tmp_path)
    for row in rows[: len(rec.requests)]:
        assert row["http_status"] == status
        assert row["response_state"] == ("decoding_failed" if compressed else "interrupted")
        assert row["normalized_response"] is None
    assert sum(row["normalized_response"] is not None for row in rows) == int(bool(reason))


class Events(httpx2.SyncByteStream):
    closed = False

    def __init__(self, wire, disconnect=False):
        self.wire = wire
        self.disconnect = disconnect

    def __iter__(self):
        yield self.wire
        if self.disconnect:
            raise httpx2.ReadError("disconnect")
        raise AssertionError("waited for EOF after terminal event")

    def close(self):
        self.closed = True


@pytest.mark.parametrize("capture", [False, True])
@pytest.mark.parametrize("case", ["terminal", "disconnect", "decode", "oversize", "inflated"])
def test_sse_is_incremental_bounded_and_closed(tmp_path, monkeypatch, capture, case):
    data = completed()["content"]
    compressed = case in {"inflated", "decode"}
    wire = {
        "disconnect": b": partial\n\n",
        "decode": b"bad gzip",
        "inflated": gzip.compress(data),
    }.get(case, data)
    stream = Events(wire, case == "disconnect")
    cap = len(data) - int(case in {"oversize", "inflated"})
    monkeypatch.setattr(compat, "MAX_RESPONSE_BYTES", cap, raising=False)

    def handler(request):
        headers = {"content-encoding": "gzip"} if compressed else {}
        return httpx2.Response(200, stream=stream, headers=headers)

    client = OpenAICompatClient(
        oauth_config(), capture_transport=capture, access_token=lambda: "access-canary"
    )
    client._client._client._transport = httpx2.MockTransport(handler)
    model = ExchangeCapture.bind(client, ExchangeCapture(tmp_path)) if capture else client
    try:
        if case == "terminal":
            assert model.complete(USER, []).message.content == "hello"
        else:
            with pytest.raises(ModelError):
                model.complete(USER, [])
    finally:
        client.close()
    assert stream.closed
    if capture:
        (row,) = read_exchanges(tmp_path)
        expected = {"terminal": "received", "decode": "decoding_failed"}
        assert row["response_state"] == expected.get(case, "interrupted")
        assert (row["normalized_response"] is not None) == (case == "terminal")


def test_sse_record_failure_closes_response(tmp_path, monkeypatch):
    stream = Events(completed()["content"])
    client = OpenAICompatClient(
        oauth_config(), capture_transport=True, access_token=lambda: "access-canary"
    )
    client._client._client._transport = httpx2.MockTransport(
        lambda request: httpx2.Response(200, stream=stream)
    )
    capture = ExchangeCapture(tmp_path)
    model = ExchangeCapture.bind(client, capture)
    monkeypatch.setattr(compat.LogicalCall, "response", lambda *a, **kw: capture.fail())
    try:
        with pytest.raises(ModelExchangeCaptureError):
            model.complete(USER, [])
    finally:
        client.close()
    assert stream.closed


@pytest.mark.parametrize("stop", [[], None, "", "end_turn", "tool_use"])
def test_anthropic_malformed_stop_is_not_success(stop):
    data = reply([], stop)
    if stop is None:
        del data["stop_reason"]
    with pytest.raises(ModelError):
        client_for(Recorder(ok(data))).complete(USER, [])


@pytest.mark.parametrize(
    "event,kind",
    [
        (SimpleNamespace(type="response.completed"), ModelError),
        (SimpleNamespace(type="error", code=[]), ModelError),
        (SimpleNamespace(type="error", code=" PROMPT_TOO_LONG "), ModelContextLimitError),
        (SimpleNamespace(type="error", code="access-canary\n" * 100), ModelError),
    ],
)
def test_stream_error_contract(event, kind):
    fake, _ = fake_client([event])
    model = OpenAICompatClient(oauth_config(), client=fake, access_token=lambda: "access-canary")
    with pytest.raises(kind) as error:
        model.complete(USER, [])
    assert "access-canary" not in str(error.value) and "\n" not in str(error.value)
    assert len(str(error.value)) < 600


@pytest.mark.parametrize(
    "invalid",
    [
        SimpleNamespace(status="failed", error=SimpleNamespace(code=["x"])),
        SimpleNamespace(status=["completed"]),
        response(text("")),
        json.JSONDecodeError("malformed", "x", 0),
    ],
)
def test_malformed_sdk_reply(invalid):
    fake, _ = fake_client(invalid)
    with pytest.raises(ModelError):
        OpenAICompatClient(ModelConfig(), client=fake).complete(USER, [])


def test_deep_tool_arguments_preserve_parse_error():
    import sys

    depth = sys.getrecursionlimit() + 1
    fake, _ = fake_client(response(function("[" * depth + "]" * depth)))
    result = OpenAICompatClient(ModelConfig(), client=fake).complete(USER, [])
    assert result.message.tool_calls[0].parse_error


@pytest.mark.parametrize(
    "prompt,output,total,expected",
    [
        (100, 7, None, {"prompt_tokens": 100, "completion_tokens": 7, "total_tokens": 107}),
        (-1, 7, 6, {"completion_tokens": 7}),
        (True, 7, 8, {"completion_tokens": 7}),
        (0, 0, 0, {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}),
        (100, 7, 6, {"prompt_tokens": 100, "completion_tokens": 7}),
    ],
)
def test_partial_responses_usage(prompt, output, total, expected):
    item = response(text())
    item.usage = SimpleNamespace(
        input_tokens=prompt,
        output_tokens=output,
        total_tokens=total,
        input_tokens_details=SimpleNamespace(cached_tokens=101),
    )
    fake, _ = fake_client(item)
    assert OpenAICompatClient(ModelConfig(), client=fake).complete(USER, []).usage == expected


@pytest.mark.parametrize(
    "written,one_hour,prompt",
    [(20, 12, 100), (None, 12, 100), (None, None, None), (20, 9, None), (None, True, None)],
)
def test_partial_anthropic_cache_creation(written, one_hour, prompt):
    creation = {"ephemeral_5m_input_tokens": 8}
    if one_hour is not None:
        creation["ephemeral_1h_input_tokens"] = one_hour
    usage = {
        "input_tokens": 20,
        "output_tokens": 7,
        "cache_read_input_tokens": 60,
        "cache_creation": creation,
    }
    if written is not None:
        usage["cache_creation_input_tokens"] = written
    counts = client_for(Recorder(ok(reply(usage=usage)))).complete(USER, []).usage
    assert counts.get("prompt_tokens") == prompt
    assert counts.get("total_tokens") == (107 if prompt else None)
    assert counts.get("cache_creation_tokens") == (20 if prompt else None)
    assert counts["completion_tokens"] == 7


def test_chain_handoff_gate_stops_before_either_transport(tmp_path):
    send = Mock(side_effect=AssertionError("handed over"))
    a, b = transport_model(send), transport_model(send)
    events = []
    model = FailoverModelClient([a, b], ["a", "b"], on_failover=events.append)
    audited = ExchangeCapture.bind(model, ExchangeCapture(tmp_path))
    stop = TimeoutError("cancelled")

    @contextmanager
    def gate():
        yield Mock(side_effect=stop)

    try:
        with audited.observe_sends(gate), pytest.raises(TimeoutError) as error:
            audited.complete(USER, [])
    finally:
        a._client.close()
        b._client.close()
    assert error.value is stop
    send.assert_not_called()
    assert not events
    (row,) = read_exchanges(tmp_path)
    assert row["response_state"] == "not_received"


def test_session_generation_changed_before_send():
    a, b = FakeClient("a"), FakeClient("b")
    model, _ = chain(a, b)
    model.complete(USER, [], prompt_cache_key="key")
    assert model.holds_session("key")
    copy_context().run(model.release_sessions, "key")
    with pytest.raises(ModelError, match="snapshot"):
        model.complete([Message("user", "delta")], [], prompt_cache_key="key")
    assert len(a.calls) == 1 and not b.calls


def test_stateless_fallback_gets_whole_transcript_once_and_cannot_resume():
    a = FakeClient("a")
    fake, create = fake_client(sdk_response("done"))
    b = OpenAICompatClient(ModelConfig(), client=fake)
    model = FailoverModelClient([a, b], ["a", "b"])
    first = model.complete(USER, [], prompt_cache_key="key")
    assert model.holds_session("key")
    a.script.append(TimeoutError())
    model.complete([*USER, first.message, Message("user", "next")], [], prompt_cache_key="key")
    options = create.call_args.kwargs
    assert [item["content"] for item in options["input"]] == ["go", "a", "next"]
    assert options["store"] is False and not model.holds_session("key")


def test_openai_gate_time_reduces_request_cap():
    clock = Clock()
    create = Mock(return_value=sdk_response("ok"))
    model = member("a", create)

    def observer():
        clock.now += 3

    deadline = Deadline.after(30, request_timeout_s=5, clock=clock)
    with deadline_scope(deadline), model.observe_sends(observer):
        model.complete(USER, [])
    assert create.call_args.kwargs["timeout"] == 2


def test_sdk_error_is_single_line_redacted_and_bounded():
    message = "secret-value\r\n\x00" + "x" * 2000
    bad = openai.BadRequestError(
        message,
        response=httpx.Response(400, request=httpx.Request("POST", "https://a.invalid")),
        body=None,
    )
    fake, _ = fake_client(bad)
    with pytest.raises(ModelError) as error:
        OpenAICompatClient(ModelConfig(api_key="secret-value"), client=fake).complete(USER, [])
    detail = str(error.value)
    assert "secret-value" not in detail and "[redacted]" in detail
    assert len(detail) <= 500 and detail.isprintable()


def test_missing_usage_and_zero_cache_counts():
    fake, _ = fake_client(response(text(), usage=None))
    assert OpenAICompatClient(ModelConfig(), client=fake).complete(USER, []).usage == {}
    payload = reply()
    del payload["usage"]
    assert client_for(Recorder(ok(payload))).complete(USER, []).usage == {}
    zero = {
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_input_tokens": 0,
        "cache_creation_input_tokens": 0,
    }
    counts = client_for(Recorder(ok(reply(usage=zero)))).complete(USER, []).usage
    assert counts == {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cached_tokens": 0,
        "cache_creation_tokens": 0,
    }
