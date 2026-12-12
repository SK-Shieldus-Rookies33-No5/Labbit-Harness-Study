"""Cross-round planner transcript replay for stateless Responses clients (Iter42 slice 3).

Contract owners: `planner/round_session.py` (`PlannerRoundSession` with a client that declares
`protocols.model_replays_transcript`, `MAX_REPLAY_GROWTH`, `MAX_REPLAY_ROUNDS`,
`RoundTurn.shape`), its use in `Planner.decide` (`planner/planning.py`: the
`planner_round_shape` event, counted on `OpenAICompatClient.observe_sends`),
`OpenAICompatClient.replays_transcript` / `replay_rounds` and
`ModelConfig.cross_round_delta` / `cross_round_delta_rounds`. Acceptance list:
docs/engineering/iter42-architecture-rfc.md section 3.6.

What a failure means for an operator: a provider file that never opted in is sent something
other than the two messages it always got (or a request field it never set); an opted-in local
server is sent a per-run `prompt_cache_key` it may reject; the model plans from a conversation
that does not add up to the state the host validates (a revoked instruction kept, a decision
the engine discarded left in place); the replayed conversation grows without bound; or the run
holds no record of how much of each round's request was meant to repeat the previous one.

Expected values: the state the host built for each round is recorded where the planner builds
it (`build_decision_messages`, the `snapshots` fixture) and what each request adds up to must
equal it. Wire bodies are read from a mocked SDK `responses.create`; no provider is contacted,
so none of this shows the cache share a real server reports (AGENTS.md).
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2
import openai
import pytest
import test_planner_round_session as round_session_tests
from test_model_responses import fake_client, response, text
from test_planner import _EMPTY_PAGE, _graph_registry, _graph_spec, _GraphExecutor
from test_planner_round_session import (
    DONE,
    GUIDED,
    INVALID,
    SYSTEM,
    Call,
    PlainModel,
    ResumingModel,
    _finish,
    _payload,
    _spec,
    _start,
    go,
    is_update,
    next_state,
    read_state,
    run_rounds,
)

from base_harness.config import OPENAI_OAUTH_BASE_URL, ModelConfig
from base_harness.deadline import Deadline, DeadlineExceeded, deadline_scope
from base_harness.errors import ModelContextLimitError, ModelError, PlannerError
from base_harness.model import OpenAICompatClient, ScriptedClient, openai_oauth
from base_harness.model.exchanges import ExchangeCapture, _AuditedModel
from base_harness.planner import Planner
from base_harness.planner.round_delta import same_json
from base_harness.planner.round_session import (
    MAX_DELTA_ROUNDS,
    MAX_REPLAY_GROWTH,
    MAX_REPLAY_ROUNDS,
    SESSION_BUDGET_SHARE,
    SHAPE_DELTA,
    SHAPE_SNAPSHOT,
    PlannerRoundSession,
    planner_delta_rounds,
)
from base_harness.protocols import (
    model_replay_rounds,
    model_replays_transcript,
    model_resumes_sessions,
    observe_model_sends,
)
from base_harness.tools import ToolRegistry
from base_harness.types import EventType, ExplorationState, Message
from tests.support import bola_route_message_scenarios as bola_scenarios

ROOT = Path(__file__).resolve().parents[1]
# The fixtures of the session-resuming suite, used by name here: the host-built state of each
# round (`snapshots`), no in-round backoff (autouse), and the synthetic Claude CLI (`cli`).
snapshots = round_session_tests.snapshots
no_backoff = round_session_tests.no_backoff
cli = round_session_tests.cli


class ReplayModel(PlainModel):
    """A scripted stateless model declaring what an opted-in `OpenAICompatClient` declares.

    It reports its sends (`observe_sends`) as that client does: one per call, except a scripted
    refusal the client raises before anything is sent (a deadline preflight, a `pre_send`
    context-limit error). The real client's own accounting is tested on a mocked transport
    (`test_shape_events_follow_the_http_sends_of_the_real_client`).
    """

    replays_transcript = True

    def __init__(self, replies, rounds: int | None = None) -> None:
        super().__init__(replies)
        self.replay_rounds = rounds
        self._on_send = None

    @contextmanager
    def observe_sends(self, on_send):
        previous, self._on_send = self._on_send, on_send
        try:
            yield
        finally:
            self._on_send = previous

    def complete(self, messages, tools, **kwargs):
        self.calls.append(Call(list(messages), kwargs))
        reply = next(self.replies)
        refused = isinstance(reply, DeadlineExceeded) or (
            isinstance(reply, ModelContextLimitError) and reply.pre_send
        )
        if self._on_send is not None and not refused:
            self._on_send()
        if isinstance(reply, Exception):
            raise reply
        return reply


class Events:
    """An event sink that keeps every event it is given."""

    def __init__(self) -> None:
        self.events: list[tuple[EventType, dict[str, Any]]] = []

    def emit(self, event: EventType, **data: Any) -> None:
        self.events.append((event, data))

    def shapes(self) -> list[dict[str, Any]]:
        return [data for event, data in self.events
                if event is EventType.GUARD and data.get("kind") == "planner_round_shape"]


def chars(messages) -> int:
    return sum(len(message.content) for message in messages)


def wire_client(config: ModelConfig, replies: int) -> tuple[OpenAICompatClient, Any]:
    """The real Responses client on a mocked SDK; each reply is decision `go(n)`."""
    fake, create = fake_client(
        *(response(text(go(n).message.content)) for n in range(1, replies + 1))
    )
    return OpenAICompatClient(config, client=fake), create


def wire_messages(body: dict[str, Any]) -> list[Message]:
    return [Message(item["role"], item["content"]) for item in body["input"]]


def replay_session(**kwargs: Any) -> PlannerRoundSession:
    return PlannerRoundSession(SimpleNamespace(replays_transcript=True), **kwargs)


def _state(round_index: int, **extra: Any) -> dict[str, Any]:
    """A unit-level state large enough that the update prompt is a small part of a round."""
    return _payload(round_index, **{"objective": "o" * 20_000, **extra})


def start(session: PlannerRoundSession, round_index: int, **kwargs: Any):
    kwargs.setdefault("payload", _state(round_index))
    return _start(session, round_index, **kwargs)


# ------------------------------------------------------------------ 1. default off


@pytest.mark.parametrize(
    "config",
    [ModelConfig(model="m"), ModelConfig(model="m", cross_round_delta=False,
                                         cross_round_delta_rounds=8)],
    ids=["absent", "explicitly off"],
)
def test_without_the_flag_every_round_sends_the_historical_two_message_body(
    snapshots, config,
):
    client, create = wire_client(config, 3)
    events = Events()
    run_rounds(Planner(client, ToolRegistry()), 3, event_sink=events)
    bodies = [call.kwargs for call in create.call_args_list]
    assert len(bodies) == len(snapshots) == 3
    for body, state in zip(bodies, snapshots, strict=True):
        # Byte for byte the body today's client builds for the host's two messages.
        system = body["input"][0]["content"]
        expected = client._responses.payload(
            [Message("system", system), Message("user", json.dumps(state, ensure_ascii=False))],
            [],
        )
        assert json.dumps(body, ensure_ascii=False) == json.dumps(expected, ensure_ascii=False)
        assert [item["role"] for item in body["input"]] == ["system", "user"]
        assert "prompt_cache_key" not in body
    assert events.shapes() == []  # and no new event either


# ------------------------------------------------------------------ 2. flag on, on the wire


def test_with_the_flag_round_two_extends_round_one_request_and_reply(snapshots):
    client, create = wire_client(ModelConfig(model="m", cross_round_delta=True), 3)
    run_rounds(Planner(client, ToolRegistry()), 3)
    first, second, third = (call.kwargs for call in create.call_args_list)

    assert [item["role"] for item in first["input"]] == ["system", "user"]
    assert [item["role"] for item in second["input"]] == ["system", "user", "assistant", "user"]
    # The first three items are round 1's request plus its accepted reply, byte for byte.
    prefix = json.dumps(second["input"][:2], ensure_ascii=False)
    assert prefix == json.dumps(first["input"], ensure_ascii=False)
    assert second["input"][2] == {"type": "message", "role": "assistant",
                                  "content": go(1).message.content}
    assert third["input"][:4] == second["input"]
    assert is_update(wire_messages(second)[-1]) and is_update(wire_messages(third)[-1])
    # Applying each update to the earlier state rebuilds exactly the state the host built.
    for body, state in zip((first, second, third), snapshots, strict=True):
        assert same_json(read_state(wire_messages(body)), state)
    # Everything else in the body is what the client always sends.
    assert {key: value for key, value in second.items() if key != "input"} == {
        key: value for key, value in first.items() if key != "input"}


# ------------------------------------------------------------------ 3. section 3.5, row by row


@pytest.mark.parametrize(
    ("breaks", "keeps"),
    [
        ({"system": Message("system", "another prompt")}, {}),
        ({"compacted": True}, {}),
        ({"recorded": "what the engine kept instead"}, {"recorded": "as returned"}),
        ({"fits": lambda _messages, _share: False}, {"fits": lambda _messages, _share: True}),
        ({"payload": {**_state(2, **GUIDED), "objective": "x" * 20_000}}, {}),
        ({"payload": _state(2, **{**GUIDED, "xss_guidance": "Probe stored only."})},
         {"payload": _state(2, **GUIDED, sqli_guidance="Added this round.")}),
        ({"round_index": 3}, {"round_index": 2}),
    ],
    ids=["system prompt changed", "round payload compacted", "engine recorded another decision",
         "near the input budget", "change list over half the state", "guidance revoked",
         "not the next round"],
)
def test_each_reset_condition_sends_a_snapshot_and_its_neighbour_continues(breaks, keeps):
    outcomes = {}
    for name, change in (("breaks", breaks), ("keeps", keeps)):
        session = replay_session()
        _finish(start(session, 1, payload=_state(1, **GUIDED)), decision="as returned")
        round_index = change.get("round_index", 2)
        turn = _start(session, **{"round_index": round_index, "recorded": "as returned",
                                  "payload": _state(round_index, **GUIDED), **change})
        outcomes[name] = turn.continued
        if not turn.continued:
            assert len(turn.messages) == 2 and turn.shape()["mode"] == SHAPE_SNAPSHOT
        else:
            assert turn.shape()["mode"] == SHAPE_DELTA
        assert turn.prompt_cache_key is None  # never a per-run key for a replay client
    assert outcomes == {"breaks": False, "keeps": True}


@pytest.mark.parametrize(
    "ending",
    ["a request was a compacted projection", "minimal-context retry (discarded)",
     "failed or salvaged (no accepted decision)"],
)
def test_a_round_the_model_did_not_read_whole_is_not_extended_but_an_accepted_one_is(ending):
    session = replay_session()
    turn = start(session, 1)
    if ending.startswith("minimal"):
        turn.discard()
    if ending.startswith("failed"):
        turn.close()
    else:
        _finish(turn, sent_as_written=not ending.startswith("a request"))
    assert not start(session, 2).continued
    accepted = replay_session()
    _finish(start(accepted, 1))
    assert start(accepted, 2).continued


def test_an_abandoned_round_is_not_extended_and_the_retry_that_replaced_it_is():
    session = replay_session()
    _finish(start(session, 1))
    abandoned = start(session, 2)
    retry = start(session, 2)  # the engine asked again while the first call ran
    assert abandoned.continued and not retry.continued
    _finish(abandoned, "late decision")
    _finish(retry, "kept decision")
    following = start(session, 3)
    assert following.continued
    assert following.messages[-2] == Message("assistant", "kept decision")


def test_a_failed_planner_round_is_not_extended_on_the_wire(snapshots):
    model = ReplayModel([go(1), INVALID, INVALID, INVALID, INVALID, go(2), go(3)])
    planner = Planner(model, ToolRegistry())
    decisions = run_rounds(planner, 1)
    with pytest.raises(PlannerError):
        planner.decide(_spec(), next_state(decisions))
    decisions.append(planner.decide(_spec(), next_state(decisions)))
    retry = model.calls[5]
    assert len(retry.messages) == 2 and json.loads(retry.messages[1].content) == snapshots[2]
    planner.decide(_spec(), next_state(decisions))
    assert model.calls[6].messages[:-1] == [*retry.messages, go(2).message]  # neighbour


def test_a_round_with_planner_tools_keeps_two_messages_and_a_tool_free_round_continues():
    model = ReplayModel([DONE, DONE])
    planner = Planner(model, _graph_registry())
    executor = _GraphExecutor({0: _EMPTY_PAGE})
    for round_index in range(2):
        planner.decide(_graph_spec(8, 8), ExplorationState(run_id="run-1",
                                                           round_index=round_index),
                       executor=executor)
    assert [len(call.messages) for call in model.calls] == [2, 2]
    assert all(call.kwargs == {} for call in model.calls)
    neighbour = ReplayModel([go(1), go(2)])
    run_rounds(Planner(neighbour, ToolRegistry()), 2)
    assert [len(call.messages) for call in neighbour.calls] == [2, 4]


def test_delta_rounds_reach_the_replay_bound_then_the_state_is_sent_whole():
    assert MAX_REPLAY_ROUNDS == 4 and MAX_DELTA_ROUNDS == 8
    for client_rounds, pattern in (
        (None, [False, True, True, True, True, False, True]),
        (2, [False, True, True, False, True, True, False]),
    ):
        session = PlannerRoundSession(
            SimpleNamespace(replays_transcript=True, replay_rounds=client_rounds)
        )
        continued = []
        for round_index in range(1, 8):
            turn = start(session, round_index)
            continued.append(turn.continued)
            _finish(turn)
        assert continued == pattern
    # An explicit bound still wins, as it does for a resuming client.
    assert replay_session(max_delta_rounds=6).max_delta_rounds == 6


# ------------------------------------------------------------------ 4. prompt_cache_key


@pytest.mark.parametrize(
    ("static", "expected"), [(None, None), ("planner-static", "planner-static")]
)
def test_a_replay_request_carries_only_the_provider_files_own_cache_key(static, expected):
    config = ModelConfig(model="m", cross_round_delta=True, prompt_cache_key=static)
    client, create = wire_client(config, 3)
    run_rounds(Planner(client, ToolRegistry()), 3)
    bodies = [call.kwargs for call in create.call_args_list]
    assert [len(body["input"]) for body in bodies] == [2, 4, 6]
    assert [body.get("prompt_cache_key") for body in bodies] == [expected] * 3


def test_a_session_resuming_client_still_gets_its_per_run_key():
    model = ResumingModel([go(1), go(2)])
    run_rounds(Planner(model, ToolRegistry()), 2)
    (key,) = {call.kwargs["prompt_cache_key"] for call in model.calls}
    assert key.startswith("planner-")


# ------------------------------------------------------------------ 5. wrapped clients


def test_the_capture_wrapper_forwards_the_replay_capability(tmp_path):
    for config in (ModelConfig(cross_round_delta=True, cross_round_delta_rounds=3),
                   ModelConfig(cross_round_delta=True), ModelConfig()):
        raw = OpenAICompatClient(config, capture_transport=True)
        try:
            audited = ExchangeCapture.bind(raw, ExchangeCapture(tmp_path / "run"))
            assert isinstance(audited, _AuditedModel)
            assert model_replays_transcript(audited) is model_replays_transcript(raw)
            assert model_replay_rounds(audited) == model_replay_rounds(raw)
            sessions = [PlannerRoundSession(client) for client in (raw, audited)]
            assert len({(s.enabled, s.replays, s.max_delta_rounds) for s in sessions}) == 1
            assert sessions[0].replays is config.cross_round_delta
        finally:
            raw.close()


def test_wrapped_and_unwrapped_replay_clients_are_sent_the_same_conversation(snapshots):
    class Wrapper:  # forwards exactly what the capture wrapper forwards
        def __init__(self, inner) -> None:
            self._inner = inner

        replays_transcript = property(lambda self: model_replays_transcript(self._inner))
        replay_rounds = property(lambda self: model_replay_rounds(self._inner))

        def complete(self, messages, tools, **kwargs):
            return self._inner.complete(messages, tools, **kwargs)

    plain, inner = ReplayModel([go(1), go(2), go(3)]), ReplayModel([go(1), go(2), go(3)])
    run_rounds(Planner(plain, ToolRegistry()), 3)
    run_rounds(Planner(Wrapper(inner), ToolRegistry()), 3)
    assert [c.messages for c in plain.calls] == [c.messages for c in inner.calls]
    assert [len(c.messages) for c in plain.calls] == [2, 4, 6]


# ------------------------------------------------------------------ 6. CLI regression


def test_the_cli_client_never_takes_the_replay_path(tmp_path, cli):
    raw = cli.client(capture_transport=True)
    try:
        audited = ExchangeCapture.bind(raw, ExchangeCapture(tmp_path / "run"))
        for client in (raw, audited):
            assert model_resumes_sessions(client) and not model_replays_transcript(client)
            session = PlannerRoundSession(client)
            assert session.resumes and not session.replays
            assert session.max_delta_rounds == planner_delta_rounds(client) == MAX_DELTA_ROUNDS
    finally:
        raw.close()


def test_a_client_declaring_both_is_treated_as_resuming(snapshots):
    class Both(ResumingModel):
        replays_transcript = True
        replay_rounds = 1

    model, events = Both([go(1), go(2), go(3)]), Events()
    run_rounds(Planner(model, ToolRegistry()), 3, event_sink=events)
    assert [len(call.messages) for call in model.calls] == [2, 4, 6]  # 8 rounds, not 1
    assert len({call.kwargs["prompt_cache_key"] for call in model.calls}) == 1
    assert events.shapes() == []
    session = PlannerRoundSession(Both([]))
    _finish(_start(session, 1), "d" * 10_000)  # no growth bound on the resume path
    assert _start(session, 2).continued


# ------------------------------------------------------------------ 7. growth bound


def test_a_conversation_longer_than_twice_its_snapshot_starts_again_from_the_snapshot():
    assert MAX_REPLAY_GROWTH == 2.0

    def second_round(decision: str):
        session = replay_session()
        _finish(start(session, 1), decision)
        return start(session, 2)

    probe = second_round("")
    snapshot = [SYSTEM, Message("user", json.dumps(_state(2), ensure_ascii=False))]
    # The update does not depend on the decision text: each extra character adds one.
    room = int(MAX_REPLAY_GROWTH * chars(snapshot)) - chars(probe.messages)
    assert room > 0 and probe.continued
    at_bound = second_round("d" * room)
    assert at_bound.continued and chars(at_bound.messages) == MAX_REPLAY_GROWTH * chars(snapshot)
    over = second_round("d" * (room + 1))
    assert not over.continued and over.messages == snapshot
    # The budget check is not what refused it, and it still sees the session share.
    seen = []
    session = replay_session()
    _finish(start(session, 1), "d" * (room + 1))
    start(session, 2, fits=lambda messages, share: seen.append(share) or True)
    assert seen == []
    _finish(start(session := replay_session(), 1), "d")
    start(session, 2, fits=lambda messages, share: seen.append(share) or True)
    assert seen == [SESSION_BUDGET_SHARE]


# ------------------------------------------------------------------ round shape event


def test_each_request_sent_records_one_shape_event_that_matches_it(snapshots):
    model, events = ReplayModel([go(1), INVALID, go(2), go(3)]), Events()
    run_rounds(Planner(model, ToolRegistry()), 3, event_sink=events)
    shapes = events.shapes()
    first, second, correction, third = model.calls
    assert len(shapes) == len(model.calls)  # one event per request, the correction included
    assert [(s["round_index"], s["request"], s["mode"], s["delta_rounds"]) for s in shapes] == [
        (1, 1, SHAPE_SNAPSHOT, 0), (2, 1, SHAPE_DELTA, 1), (2, 2, SHAPE_DELTA, 1),
        (3, 1, SHAPE_DELTA, 2)]
    assert all(set(s) == {"kind", "scope", "round_index", "request", "projected", "mode",
                          "delta_rounds", "prefix_chars", "total_chars"}
               and s["scope"] == "planner" and s["projected"] is False for s in shapes)
    assert (shapes[0]["prefix_chars"], shapes[0]["total_chars"]) == (0, chars(first.messages))
    assert shapes[1]["prefix_chars"] == chars(first.messages) + len(go(1).message.content)
    assert shapes[1]["total_chars"] == chars(second.messages)
    # The correction request carries the same previous-round prefix and what it really sent.
    assert shapes[2]["prefix_chars"] == shapes[1]["prefix_chars"]
    assert shapes[2]["total_chars"] == chars(correction.messages) > chars(second.messages)
    assert shapes[3]["prefix_chars"] == chars(third.messages[:-1])
    assert shapes[3]["total_chars"] == chars(third.messages)


@pytest.mark.parametrize(
    ("failure", "sent"),
    [(DeadlineExceeded("planner phase deadline exhausted before the call"), False),
     (ModelContextLimitError("estimated input over the window", pre_send=True), False),
     (ModelError("HTTP 500 from the provider"), True)],
    ids=["deadline preflight refusal", "refused before sending", "failed after sending"],
)
def test_a_request_refused_before_it_was_sent_records_no_shape_event(snapshots, failure, sent):
    # The scripted model raises what the adapter raises: a preflight refusal is raised before
    # any byte is sent, a provider failure after the request went out.
    model, events = ReplayModel([failure]), Events()
    with pytest.raises((PlannerError, ModelError)):
        Planner(model, ToolRegistry()).decide(_spec(), ExplorationState(run_id="run-1"),
                                              event_sink=events)
    assert len(model.calls) == 1
    if sent:
        (shape,) = events.shapes()
        assert (shape["request"], shape["mode"], shape["total_chars"]) == (
            1, SHAPE_SNAPSHOT, chars(model.calls[0].messages))
    else:
        assert events.shapes() == []


@pytest.mark.parametrize("state", [None, ExplorationState(run_id="")], ids=["no state", "no id"])
def test_a_round_without_a_run_id_records_a_snapshot_shape_for_its_request(snapshots, state):
    model, events = ReplayModel([go(1), go(1)]), Events()
    planner = Planner(model, ToolRegistry())
    for _ in range(2):  # unrelated callers: no conversation, but each request is described
        planner.decide(_spec(), state, event_sink=events)
    assert [len(call.messages) for call in model.calls] == [2, 2]
    assert [(s["round_index"], s["request"], s["mode"], s["delta_rounds"], s["prefix_chars"],
             s["total_chars"]) for s in events.shapes()] == [
        (1, 1, SHAPE_SNAPSHOT, 0, 0, chars(call.messages)) for call in model.calls]


@pytest.mark.parametrize("model_type", [PlainModel, ResumingModel])
def test_no_shape_event_for_clients_that_do_not_replay(snapshots, model_type):
    events = Events()
    run_rounds(Planner(model_type([go(1), go(2)]), ToolRegistry()), 2, event_sink=events)
    assert events.shapes() == []


def test_a_replay_client_that_does_not_report_its_sends_records_no_shape_event(snapshots):
    # No send is inferred from the model steps charged; only the client can say it sent.
    class Silent(PlainModel):
        replays_transcript = True

    model, events = Silent([go(1), INVALID, go(2)]), Events()
    run_rounds(Planner(model, ToolRegistry()), 2, event_sink=events)
    assert len(model.calls) == 3 and events.shapes() == []


# -------------------------------------------------- shape events on the real client's HTTP sends


def _decision_body(n: int) -> dict[str, Any]:
    return response(text(go(n).message.content)).model_dump(mode="json")


def _server_error() -> httpx2.Response:
    return httpx2.Response(500, json={"error": {"message": "upstream", "type": "server_error"}})


def http_replay_client(
    replies, config: ModelConfig | None = None, **kwargs: Any
) -> tuple[OpenAICompatClient, list[dict[str, Any]]]:
    """The real Responses client and SDK on a mocked HTTP transport.

    `replies` are the transport's responses in order; the returned list holds the body of each
    request that reached the transport, which is what "sent" means here.
    """
    pending, sent = list(replies), []

    def transport(request: httpx2.Request) -> httpx2.Response:
        sent.append(json.loads(request.content))
        return pending.pop(0)

    sdk = openai.OpenAI(
        api_key="test-key",
        base_url=(config or ModelConfig()).base_url,
        http_client=httpx2.Client(transport=httpx2.MockTransport(transport)),
        max_retries=0,
    )
    config = config or ModelConfig(model="m", cross_round_delta=True)
    kwargs.setdefault("sleep", lambda seconds: None)
    return OpenAICompatClient(config, client=sdk, **kwargs), sent


def _decide_round(client, events: Events) -> Any:
    return Planner(client, ToolRegistry()).decide(
        _spec(), ExplorationState(run_id="run-1"), event_sink=events
    )


def _request_texts(sent: list[dict[str, Any]]) -> list[int]:
    return [sum(len(item["content"]) for item in body["input"]) for body in sent]


def test_shape_events_follow_the_http_sends_of_the_real_client(snapshots):
    # A transient 5xx is retried by the adapter inside one model step: two HTTP sends, two
    # events (at db5a640: one, the step charged). Each event describes the request it precedes.
    client, sent = http_replay_client(
        [_server_error(), httpx2.Response(200, json=_decision_body(1))]
    )
    events = Events()
    decision = _decide_round(client, events)
    assert [intent.id for intent in decision.intents] == ["i1"]
    assert len(sent) == 2 and sent[0] == sent[1]
    shapes = events.shapes()
    assert [(s["round_index"], s["request"], s["mode"]) for s in shapes] == [
        (1, 1, SHAPE_SNAPSHOT), (1, 2, SHAPE_SNAPSHOT)]
    assert [s["total_chars"] for s in shapes] == _request_texts(sent)


def test_a_deadline_ending_in_the_retry_backoff_keeps_the_event_of_the_send_made(snapshots):
    # The first send fails with a 5xx; the backoff (60 s) is longer than the 30 s left, so the
    # adapter raises DeadlineExceeded without a second send: one send, one event (at db5a640:
    # none, as a deadline is not charged a model step).
    now = [1000.0]
    deadline = Deadline.after(30.0, clock=lambda: now[0], label="planner")
    config = ModelConfig(model="m", cross_round_delta=True, retry_backoff_base_s=60.0)
    slept: list[float] = []
    client, sent = http_replay_client(
        [_server_error(), httpx2.Response(200, json=_decision_body(1))], config,
        sleep=slept.append,
    )
    events = Events()
    with deadline_scope(deadline), pytest.raises(DeadlineExceeded, match="no time to retry"):
        _decide_round(client, events)
    assert len(sent) == 1 and slept == []
    (shape,) = events.shapes()
    assert (shape["request"], shape["mode"], shape["total_chars"]) == (
        1, SHAPE_SNAPSHOT, _request_texts(sent)[0])


def _oauth_config() -> ModelConfig:
    return ModelConfig(
        model="m", base_url=OPENAI_OAUTH_BASE_URL, auth_mode="openai_oauth",
        api_format="openai_responses", max_output_tokens=None, cross_round_delta=True,
    )


def _sse_completed(n: int) -> httpx2.Response:
    events = [
        {"type": "response.created", "sequence_number": 0,
         "response": {**_decision_body(n), "output": []}},
        {"type": "response.completed", "sequence_number": 1, "response": _decision_body(n)},
    ]
    body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
    return httpx2.Response(200, content=body.encode(),
                           headers={"content-type": "text/event-stream"})


@pytest.mark.parametrize(
    ("tokens", "sends"),
    [(["token-1", openai_oauth.OAuthError("signed out")], 0),
     (["token-1", openai_oauth.OAuthError("refresh pending", retryable=True), "token-2"], 1)],
    ids=["token never obtained", "token obtained on the retry"],
)
def test_an_oauth_token_that_cannot_be_obtained_sends_nothing_and_records_no_event(
    snapshots, tokens, sends,
):
    # The token is asked for before each send (the first value is the constructor's check).
    # A failed token preflight sends nothing: no event (at db5a640: one, the step charged).
    # Paired: once the token is obtained the request is sent and has its event.
    pending = list(tokens)

    def access_token() -> str:
        value = pending.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    client, sent = http_replay_client(
        [_sse_completed(1)], _oauth_config(), access_token=access_token
    )
    events = Events()
    if sends:
        _decide_round(client, events)
    else:
        with pytest.raises(PlannerError, match="signed out"):
            _decide_round(client, events)
    assert pending == [] and len(sent) == sends
    assert [s["request"] for s in events.shapes()] == list(range(1, sends + 1))
    assert [s["total_chars"] for s in events.shapes()] == _request_texts(sent)


def test_send_observation_is_scoped_to_one_client_and_forwarded_by_the_capture_wrapper(
    tmp_path,
):
    seen: list[str] = []
    observed, sent = http_replay_client(
        [httpx2.Response(200, json=_decision_body(n)) for n in (1, 2)]
    )
    other, other_sent = http_replay_client([httpx2.Response(200, json=_decision_body(1))])
    audited = ExchangeCapture.bind(observed, ExchangeCapture(tmp_path / "run"))
    assert isinstance(audited, _AuditedModel)
    with observe_model_sends(audited, lambda: seen.append("send")):
        other.complete([Message("user", "another client")], [])
        assert seen == [] and len(other_sent) == 1
        observed.complete([Message("user", "the observed client")], [])
    assert seen == ["send"] and len(sent) == 1
    observed.complete([Message("user", "after the context")], [])  # not reported
    assert seen == ["send"] and len(sent) == 2
    # A client that cannot report its sends gets a context that never calls back.
    with observe_model_sends(object(), lambda: seen.append("never")):
        pass
    assert seen == ["send"]


# ------------------------------------------------------------------ host briefs after the state

BRIEF = Message("user", "Synthetic brief: lead L1 remains REVIEW until its receipts are pinned.")
ADDED = Message("user", "Synthetic brief: lead L2 has two verified account contexts.")


@pytest.mark.parametrize("make_session", [replay_session, round_session_tests._session],
                         ids=["replay", "resuming"])
@pytest.mark.parametrize(
    ("second", "continued"),
    [((BRIEF,), True), ((BRIEF, ADDED), True), ((), False),
     ((Message("user", BRIEF.content + " Reworded."),), False), ((ADDED,), False)],
    ids=["repeated", "one added", "withdrawn", "reworded", "replaced"],
)
def test_a_brief_the_next_round_withdraws_or_changes_sends_the_state_whole(
    make_session, second, continued,
):
    session = make_session()
    first = start(session, 1, instructions=(BRIEF,))
    assert first.messages[2:] == [BRIEF]  # after the state, outside its payload
    _finish(first)
    turn = start(session, 2, instructions=second)
    assert turn.continued is continued
    assert turn.messages[len(turn.messages) - len(second):] == list(second)
    assert same_json(read_state(turn.messages), _state(2))
    if continued:
        assert turn.messages[:4] == [*first.messages, Message("assistant", "decision")]
        assert is_update(turn.messages[4]) and len(turn.messages) == 5 + len(second)
        # A rebase inside the round keeps this round's briefs after the whole state.
        assert turn.rebase()
        assert turn.messages[2:] == list(second)
    else:
        state = Message("user", json.dumps(_state(2), ensure_ascii=False))
        assert turn.messages == [SYSTEM, state, *second]


def _blocker_round_pair(promote: bool):
    """Two planner rounds of the BOLA discovery_blocker scenario on a replay client.

    Round 1 sends the host brief that the lead remains REVIEW. Before round 2 the discovery
    registry gains the two account receipts when `promote` is set, so round 2's brief becomes
    the detail stage; the state payload is the same either way.
    """
    lead = bola_scenarios._account_lead()
    reply = bola_scenarios._reply(bola_scenarios._terminal(
        f"REVIEW {lead.candidate_id}: missing complete approved identity/list receipts"))
    model = ScriptedClient([reply, reply])
    model.replays_transcript = True
    seeds = bola_scenarios._AccountSeeds()
    planner = bola_scenarios._planner(
        model, bola_list_registry=object(), bola_discovery_registry=seeds,
        auth_store=bola_scenarios._Auth(),
    )
    prior = bola_scenarios._prior(
        1, "seed-list", lead.candidate_id,
        ("http_request", "auth_context_handoff", "bola_seed_account_list"))
    state = bola_scenarios._state(
        round_index=1, decisions=(prior,), summaries=(bola_scenarios._done("seed-list"),),
        candidates=(lead,))
    decision = planner.decide(bola_scenarios._SPEC, state)
    if promote:
        seeds.receipts = bola_scenarios._account_receipts()
    planner.decide(bola_scenarios._SPEC, replace(
        state, round_index=2, decisions=(*state.decisions, decision)))
    return [messages for messages, _tools in model.calls]


def test_a_planner_round_whose_brief_changed_does_not_keep_the_withdrawn_one(snapshots):
    blocker = "remains REVIEW: missing complete approved identity/list receipts"
    kept_first, kept_second = _blocker_round_pair(promote=False)
    changed_first, changed_second = _blocker_round_pair(promote=True)
    # The only difference between the two second rounds is the brief: the same state was built.
    assert snapshots[1] == snapshots[3] and kept_first == changed_first
    assert blocker in kept_first[2].content and len(kept_first) == 3
    # The same brief again: the round extends round 1 and repeats it after the update.
    assert kept_second[:4] == [*kept_first, kept_second[3]] and is_update(kept_second[4])
    assert kept_second[5] == kept_first[2]
    # A new brief: the state is sent whole with only that brief; the blocker is gone.
    assert len(changed_second) == 3 and json.loads(changed_second[1].content) == snapshots[3]
    assert "detail" in changed_second[2].content
    assert all(blocker not in message.content for message in changed_second)


# ------------------------------------------------------------------ 8. provider files stay off


def test_no_checked_in_provider_file_turns_replay_on():
    files = sorted((ROOT / "providers").glob("*.json"))
    assert files
    for path in files:
        document = json.loads(path.read_text(encoding="utf-8"))
        assert not {"cross_round_delta", "cross_round_delta_rounds"} & document.keys(), path


# ------------------------------------------------------------------ 10. offline replay check


def _seven_round_states() -> list[dict[str, Any]]:
    """A synthetic run shaped like section 3.2: a large invariant head, then growing sections."""
    head = {
        "objective": "Assess the catalog service. " * 400,
        "xss_guidance": "Probe every reflected parameter. " * 60,
        "intent_ledger_schema": {"fields": ["id", "end", "outcome"] * 40},
    }
    states = []
    for round_index in range(1, 8):
        states.append({
            "round_index": round_index,
            **head,
            "intent_ledger": [{"id": f"i{n}", "end": "completed", "outcome": "o" * 300}
                              for n in range(1, round_index * 3)],
            "findings": [{"finding_id": f"f{n}", "detail": "d" * 500}
                         for n in range(1, round_index * 2)],
            "remaining_intents": 40 - round_index,
        })
    return states


def test_continued_rounds_keep_at_least_three_quarters_of_the_request_in_the_stable_prefix():
    session = replay_session(max_delta_rounds=8)
    shapes, sent = [], []
    for state in _seven_round_states():
        turn = session.open("run-1")
        snapshot = [SYSTEM, Message("user", json.dumps(state, ensure_ascii=False))]
        turn.start(snapshot, state, round_index=state["round_index"], resumable=True,
                   fits=lambda _m, _s: True)
        shapes.append(turn.shape())
        sent.append(list(turn.messages))
        assert same_json(read_state(turn.messages), state)
        _finish(turn, json.dumps({"action": "continue", "round": state["round_index"]}))
    continued = [shape for shape in shapes if shape["mode"] == SHAPE_DELTA]
    assert len(continued) >= 5  # not vacuous: most rounds extend the previous request
    for shape in continued:
        assert shape["prefix_chars"] / shape["total_chars"] >= 0.75, shape
    # The prefix is literally the previous request and its reply.
    for earlier, later, shape in zip(sent, sent[1:], shapes[1:], strict=False):
        if shape["mode"] == SHAPE_DELTA:
            assert later[: len(earlier)] == earlier


def test_planner_event_adapter_handles_round_index_in_planner_round_shape():
    from base_harness.engine.run_events import _PlannerEventAdapter

    recorded: list[tuple[str, int, dict]] = []

    def emit_fn(event, *, round_index=0, intent_id="", worker_run_id="", **data):
        recorded.append((str(event), round_index, data))

    adapter = _PlannerEventAdapter(emit_fn, round_index=3)
    adapter.emit(
        EventType.GUARD,
        kind="planner_round_shape",
        scope="planner",
        round_index=3,
        request=1,
        mode="snapshot",
    )
    assert len(recorded) == 1
    kind, round_index, data = recorded[0]
    assert kind == EventType.GUARD.value
    assert round_index == 3
    assert data["kind"] == "planner_round_shape"
    assert "round_index" not in data
