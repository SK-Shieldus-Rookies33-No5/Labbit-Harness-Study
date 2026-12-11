"""Cross-round planner conversation for a model that resumes sessions (Iter35).

Contract owners: `planner/round_session.py` (`PlannerRoundSession`, `RoundTurn`), its use in
`Planner.decide` (`planner/planning.py`) and `run_planner_conversation`
(`planner/iterative.py`), and `ClaudeCliClient`'s session reuse. Observed in the live run
bank-full-checklist-mythos-qwen4-opus-hybrid-19751271: every planning round started a new CLI
session (`--session-id`) and sent the whole state again (44 KB in round 1, 555 KB in round 47),
so 8.9% of the planner's input tokens were cache reads, while workers reached 61-81%.

What a failure means for an operator: the planner again pays for its whole state every round
(no `--resume`, or a resume that sends everything), or, worse, the model plans from a state
the host does not hold (an update that does not add up, a conversation that kept a compacted
or minimal state, a decision of an abandoned round), or a provider without session resume is
sent something other than the two messages it always got.

Expected values: the state the host built for each round is recorded where the planner builds
it (`build_decision_messages`, the same bytes a model without session resume is sent) and the
state read back from each request must equal it. Session flags and stdin are read from the
synthetic CLI of test_claude_cli_provider.py; no real `claude` binary or provider is used, so
none of this shows the cache hit rate a real provider reports (AGENTS.md).
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_claude_cli_provider import FakeCli, conversation, session_arg, text_result
from test_engine import _decision_json, _intent_dict, _text
from test_intent_lineage_integration import COMPLETE as LINEAGE_COMPLETE
from test_intent_lineage_integration import RoundPlanner, _continue
from test_planner import _EMPTY_PAGE, _graph_registry, _graph_spec, _GraphExecutor
from test_planner_context_folding import REFUSAL, _fill, _is_full_view, _retries, _run
from test_time_budgets import FakeWorker

from base_harness.config import validate_prompt_cache_key
from base_harness.context_compaction import estimate_client_input_tokens
from base_harness.engine import ExplorationEngine
from base_harness.errors import ModelContextLimitError, PlannerError
from base_harness.model import ScriptedClient
from base_harness.model.exchanges import ExchangeCapture, read_exchanges
from base_harness.planner import Planner, iterative, planning
from base_harness.planner.iterative import PlannerContextRecovery, run_planner_conversation
from base_harness.planner.ledger_folding import FOLDED_SUMMARY_KEY
from base_harness.planner.round_delta import apply_state_delta, same_json
from base_harness.planner.round_session import (
    MAX_DELTA_ROUNDS,
    MAX_RUNS,
    SESSION_BUDGET_SHARE,
    PlannerRoundSession,
)
from base_harness.prompts import load_prompt
from base_harness.protocols import model_replays_transcript, model_resumes_sessions
from base_harness.tools import ToolRegistry
from base_harness.types import (
    EngineStopReason,
    ExplorationState,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
)

# Long enough that a state update is visibly smaller than the state.
OBJECTIVE = "Assess the catalog service." + " Cover every listed route, record the outcome." * 300
INVALID = _text('{"action":"bogus"}')
CUT = replace(_text('{"action":"continue","summary":"a rationale that never'),
              finish_reason=FinishReason.LENGTH)
DONE = _decision_json("complete", "done")
FINAL = '{"summary":"done","objective_outcome":"incomplete"}'
UPDATE = "planner_state_update"


def go(n: int) -> ModelResponse:
    """A valid continue decision of round `n` with one intent of its own."""
    return _decision_json("continue", f"round {n}", [_intent_dict(f"i{n}", max_steps=1)])


def _spec(**limits: Any) -> ObjectiveSpec:
    return ObjectiveSpec(OBJECTIVE, constraints=RunConstraints(**limits))


@pytest.fixture
def snapshots(monkeypatch) -> list[dict[str, Any]]:
    """The whole state the host built, one entry per build in order: the expectation."""
    built: list[dict[str, Any]] = []
    original = planning.build_decision_messages

    def record(*args, **kwargs):
        messages = original(*args, **kwargs)
        built.append(json.loads(messages[1].content))
        return messages

    monkeypatch.setattr(planning, "build_decision_messages", record)
    return built


@pytest.fixture(autouse=True)
def no_backoff(monkeypatch) -> None:
    monkeypatch.setattr(iterative, "_in_round_retry_sleep", lambda _delay: None)


def read_state(messages) -> dict[str, Any] | None:
    """The planner state a request adds up to: its first state plus every update, in order."""
    state = None
    for message in messages:
        role = message.role if isinstance(message, Message) else message["role"]
        content = message.content if isinstance(message, Message) else message["content"]
        if role != "user":
            continue
        try:
            value = json.loads(content)
        except ValueError:
            continue  # a correction or nudge in plain words
        if isinstance(value, dict) and UPDATE in value:
            update = value[UPDATE]
            assert state is not None and update["previous_round_index"] == state["round_index"]
            state = apply_state_delta(state, update["changes"])
            assert state["round_index"] == update["round_index"]
        elif isinstance(value, dict) and state is None:
            state = value
    return state


def is_update(message: Message) -> bool:
    return message.role == "user" and message.content.startswith('{"' + UPDATE + '"')


@dataclass
class Call:
    messages: list[Message]
    kwargs: dict[str, Any]

    @property
    def key(self) -> str | None:
        return self.kwargs.get("prompt_cache_key")


class PlainModel:
    """A scripted model without session resume that records every keyword it is given."""

    def __init__(self, replies) -> None:
        self.replies = iter(replies)
        self.calls: list[Call] = []

    def complete(self, messages, tools, **kwargs):
        self.calls.append(Call(list(messages), kwargs))
        reply = next(self.replies)
        if isinstance(reply, Exception):
            raise reply
        return reply


class ResumingModel(PlainModel):
    """The same model declaring what `ClaudeCliClient` declares."""

    resumes_sessions = True


def run_rounds(planner: Planner, rounds: int, spec: ObjectiveSpec | None = None, *,
               run_id: str = "run-1", **kwargs):
    """Decide `rounds` consecutive rounds, recording each decision as the engine would."""
    state = ExplorationState(run_id=run_id)
    decisions = []
    for _ in range(rounds):
        decision = planner.decide(spec or _spec(), state, **kwargs)
        decisions.append(decision)
        state = replace(
            state, round_index=state.round_index + 1, decisions=(*state.decisions, decision)
        )
    return decisions


def next_state(decisions) -> ExplorationState:
    return ExplorationState(
        run_id="run-1", round_index=len(decisions), decisions=tuple(decisions)
    )


# ------------------------------------------------------------------ providers without resume


def test_a_model_without_session_resume_is_sent_the_whole_state_every_round(snapshots):
    model = PlainModel([go(1), go(2), go(3)])
    run_rounds(Planner(model, ToolRegistry()), 3)
    assert [call.kwargs for call in model.calls] == [{}, {}, {}]  # no cache key either
    assert len(snapshots) == 3
    for call, state in zip(model.calls, snapshots, strict=True):
        assert [message.role for message in call.messages] == ["system", "user"]
        assert call.messages[1].content == json.dumps(state, ensure_ascii=False)
    assert [state["round_index"] for state in snapshots] == [1, 2, 3]


def test_the_planner_switch_turns_the_conversation_off_for_a_resuming_model(snapshots):
    model = ResumingModel([go(1), go(2)])
    run_rounds(Planner(model, ToolRegistry(), cross_round_session=False), 2)
    assert [(len(call.messages), call.kwargs) for call in model.calls] == [(2, {}), (2, {})]


def test_only_clients_that_declare_it_resume_sessions(tmp_path, cli):
    raw = cli.client(capture_transport=True)
    audited = ExchangeCapture.bind(raw, ExchangeCapture(tmp_path / "run"))
    plain = ScriptedClient([])
    # The planner's model is the client itself or its exchange-capture wrapper (app.py).
    assert model_resumes_sessions(raw) and model_resumes_sessions(audited)
    assert not model_resumes_sessions(plain)
    assert not model_resumes_sessions(SimpleNamespace(resumes_sessions="yes"))
    # Transcript replay (Iter42) is a different capability: the CLI never declares it, so a
    # CLI planner keeps its session path, its per-run key and its bound of MAX_DELTA_ROUNDS.
    for client in (raw, audited):
        assert not model_replays_transcript(client)
        session = PlannerRoundSession(client)
        assert session.resumes and not session.replays
        assert session.max_delta_rounds == MAX_DELTA_ROUNDS
    raw.close()


def test_a_resuming_model_records_no_round_shape_event(snapshots):
    events: list[dict[str, Any]] = []
    sink = SimpleNamespace(emit=lambda _event, **data: events.append(data))
    run_rounds(Planner(ResumingModel([go(1), go(2)]), ToolRegistry()), 2, event_sink=sink)
    assert all(data.get("kind") != "planner_round_shape" for data in events)


# ------------------------------------------------------------------ the continued conversation


def test_each_round_extends_the_previous_one_with_only_what_changed(snapshots):
    model = ResumingModel([go(1), go(2), go(3)])
    run_rounds(Planner(model, ToolRegistry()), 3)
    first, second, third = model.calls

    assert [message.role for message in first.messages] == ["system", "user"]
    assert second.messages[:-1] == [*first.messages, go(1).message]
    assert third.messages[:-1] == [*second.messages, go(2).message]
    assert is_update(second.messages[-1]) and is_update(third.messages[-1])
    for call, state in zip(model.calls, snapshots, strict=True):
        assert same_json(read_state(call.messages), state)

    update = json.loads(third.messages[-1].content)[UPDATE]
    assert (update["previous_round_index"], update["round_index"]) == (2, 3)
    assert update["how_to_read"] == load_prompt("planner/round_update.md")
    whole = len(json.dumps(snapshots[2], ensure_ascii=False))
    assert len(third.messages[-1].content) < whole / 2
    # One run, one scope for the client's sessions; another planner never shares it.
    (key,) = {call.key for call in model.calls}
    assert validate_prompt_cache_key(key) == key
    other = ResumingModel([go(1)])
    run_rounds(Planner(other, ToolRegistry()), 1)
    assert other.calls[0].key != key


def test_two_runs_on_one_planner_keep_separate_conversations_and_scopes(snapshots):
    model = ResumingModel([go(1), go(1), go(2), go(2), go(3), go(3)])
    planner = Planner(model, ToolRegistry())
    states = {run: ExplorationState(run_id=run) for run in ("run-a", "run-b")}
    specs = {run: ObjectiveSpec(f"{OBJECTIVE} Objective of {run}.") for run in states}
    for _ in range(3):  # the two runs take turns, as two engines sharing the planner would
        for run, state in states.items():
            decision = planner.decide(specs[run], state)
            states[run] = replace(
                state, round_index=state.round_index + 1,
                decisions=(*state.decisions, decision),
            )
    calls = {"run-a": model.calls[0::2], "run-b": model.calls[1::2]}
    keys = {run: {call.key for call in seen} for run, seen in calls.items()}
    assert all(len(key) == 1 for key in keys.values())
    assert keys["run-a"] != keys["run-b"]  # never one client scope for two runs
    for run, (first, second, third) in calls.items():
        # Neither run's rounds reset or enter the other's conversation.
        other = "run-b" if run == "run-a" else "run-a"
        assert len(first.messages) == 2 and f"Objective of {run}." in first.messages[1].content
        assert second.messages[:-1] == [*first.messages, go(1).message]
        assert third.messages[:-1] == [*second.messages, go(2).message]
        assert all(f"Objective of {other}." not in m.content for m in third.messages[1:])
    for call, state in zip(model.calls, snapshots, strict=True):
        assert same_json(read_state(call.messages), state)


@pytest.mark.parametrize("recorded", ["fewer intents", "another summary", "nothing"])
def test_a_decision_the_engine_did_not_record_as_made_is_not_extended(snapshots, recorded):
    model = ResumingModel([go(1), go(2), go(3)])
    planner = Planner(model, ToolRegistry())
    (first,) = run_rounds(planner, 1)
    # What the engine kept of round 1: a budget fit dropped its intent, the decision was
    # replaced, or (round asked again without a record) nothing at all.
    kept = {
        "fewer intents": (replace(first, intents=()),),
        "another summary": (replace(first, summary="changed by the host"),),
        "nothing": (),
    }[recorded]
    state = ExplorationState(run_id="run-1", round_index=1, decisions=kept)
    second = planner.decide(_spec(), state)
    assert len(model.calls[1].messages) == 2  # the whole state, not round 1's own decision text
    assert json.loads(model.calls[1].messages[1].content) == snapshots[1]
    assert go(1).message not in model.calls[1].messages
    # Recorded as made, the following round extends that whole state.
    planner.decide(_spec(), replace(state, round_index=2, decisions=(*kept, second)))
    assert model.calls[2].messages[:-1] == [*model.calls[1].messages, go(2).message]


def test_a_rejected_decision_and_its_correction_stay_in_the_conversation(snapshots):
    model = ResumingModel([go(1), INVALID, go(2), go(3)])
    decisions = run_rounds(Planner(model, ToolRegistry()), 3)
    _first, rejected, corrected, third = model.calls

    assert decisions[1].planner_steps == 2
    assert corrected.messages[: len(rejected.messages) + 1] == [
        *rejected.messages, INVALID.message]
    correction = corrected.messages[-1]
    assert correction.role == "user" and "was rejected" in correction.content
    # Round 3 continues from the accepted decision, not from the rejected one.
    assert third.messages[:-1] == [*corrected.messages, go(2).message]
    assert is_update(third.messages[-1])
    assert same_json(read_state(third.messages), snapshots[2])
    assert sum(message == INVALID.message for message in third.messages) == 1


def test_a_truncated_response_is_not_kept_and_the_next_round_still_extends(snapshots):
    model = ResumingModel([go(1), CUT, go(2), go(3)])
    run_rounds(Planner(model, ToolRegistry()), 3)
    _first, cut, retried, third = model.calls

    assert retried.messages == [
        *cut.messages, Message("user", iterative._LENGTH_RECOVERY_NUDGE)]
    assert third.messages[:-1] == [*retried.messages, go(2).message]
    assert all(CUT.message.content not in message.content for message in third.messages)
    assert same_json(read_state(third.messages), snapshots[2])


# ------------------------------------------------------------------ rebase to the whole state


def test_a_context_limit_error_rebases_the_round_onto_its_whole_state(snapshots):
    limit = ModelContextLimitError("prompt is too long")
    model = ResumingModel([go(1), limit, go(2), go(3)])
    decisions = run_rounds(Planner(model, ToolRegistry()), 3)
    first, refused, rebased, third = model.calls

    assert len(refused.messages) == 4 and is_update(refused.messages[-1])
    # The retry is the two-message form every other provider gets, for this round's state.
    assert rebased.messages == [
        first.messages[0], Message("user", json.dumps(snapshots[1], ensure_ascii=False))]
    assert decisions[1].planner_steps == 2  # the refused request is a charged step
    # Round 3 extends the rebased conversation: round 1 is gone from it.
    assert third.messages[:-1] == [*rebased.messages, go(2).message]
    assert same_json(read_state(third.messages), snapshots[2])
    assert len({call.key for call in model.calls}) == 1


def test_the_rebased_round_keeps_its_own_reactive_compaction_and_a_failure_resets(snapshots):
    limit = ModelContextLimitError("prompt is too long")
    model = ResumingModel([go(1), limit, limit, go(2)])
    planner = Planner(model, ToolRegistry())
    (first,) = run_rounds(planner, 1)
    # The whole state of this small run cannot shrink, so the second refusal ends the round
    # exactly as it does without a conversation.
    with pytest.raises(PlannerError, match="planning model failed: prompt is too long"):
        planner.decide(_spec(), next_state([first]))
    assert [len(call.messages) for call in model.calls] == [2, 4, 2]
    planner.decide(_spec(), next_state([first]))
    assert len(model.calls[3].messages) == 2  # a failed round is not extended


def test_a_conversation_near_the_input_budget_starts_again_from_the_whole_state(
    monkeypatch, snapshots
):
    budget: list[int | None] = [None]
    monkeypatch.setattr(planning, "input_token_budget", lambda _config: budget[0])
    model = ResumingModel([go(1), go(2), go(3)])
    planner = Planner(model, ToolRegistry())
    decisions = run_rounds(planner, 1)
    whole = estimate_client_input_tokens(model, model.calls[0].messages, [])
    # The whole state fits the budget; the conversation (that state, the decision and the
    # update) is larger than the share of the budget a continued round may start with.
    budget[0] = int(whole / SESSION_BUDGET_SHARE)
    decisions.append(planner.decide(_spec(), next_state(decisions)))
    assert len(model.calls[1].messages) == 2
    assert json.loads(model.calls[1].messages[1].content) == snapshots[1]
    budget[0] = None
    planner.decide(_spec(), next_state(decisions))
    assert model.calls[2].messages[:-1] == [*model.calls[1].messages, go(2).message]


def test_an_in_round_projection_takes_the_whole_state_before_it_compacts():
    # run_planner_conversation's own gate: the continued list is over budget, the whole state
    # is not. Sizes are raw characters here (wire factor 3 bytes per token).
    system = Message("system", "plan")
    earlier = [system, Message("user", "old state " * 400), Message("assistant", "decision"),
               Message("user", "update")]
    snapshot = [system, Message("user", "new state " * 40)]
    messages = list(earlier)

    def rebase() -> bool:
        messages[:] = snapshot
        return True

    model = PlainModel([DONE])
    model.model_config = SimpleNamespace(
        context_window_tokens=700, context_output_reserve_tokens=100)
    recovery = PlannerContextRecovery(rebase=rebase, prompt_cache_key="planner-test")
    content, steps, _calls = run_planner_conversation(
        model, ToolRegistry(), _spec(), messages, executor=None, event_sink=None,
        run_id="r", error_cls=PlannerError, context_recovery=recovery,
    )
    assert (content, steps) == (DONE.message.content, 1)
    (call,) = model.calls
    assert call.messages == snapshot and call.key == "planner-test"
    assert recovery.rebase is None and not recovery.projected and recovery.compactions == 0


def test_a_failed_round_is_not_extended(snapshots):
    model = ResumingModel([go(1), INVALID, INVALID, INVALID, INVALID, go(2), go(3)])
    planner = Planner(model, ToolRegistry())
    decisions = run_rounds(planner, 1)
    with pytest.raises(PlannerError):
        planner.decide(_spec(), next_state(decisions))
    decisions.append(planner.decide(_spec(), next_state(decisions)))
    retry = model.calls[5]
    assert len(retry.messages) == 2 and json.loads(retry.messages[1].content) == snapshots[2]
    planner.decide(_spec(), next_state(decisions))
    assert model.calls[6].messages[:-1] == [*retry.messages, go(2).message]


def test_a_round_with_planner_tools_keeps_the_two_message_form_and_no_cache_key():
    model = ResumingModel([DONE, DONE])
    planner = Planner(model, _graph_registry())
    executor = _GraphExecutor({0: _EMPTY_PAGE})
    state = ExplorationState(run_id="run-1")
    for round_index in range(2):
        planner.decide(_graph_spec(8, 8), replace(state, round_index=round_index),
                       executor=executor)
    assert [len(call.messages) for call in model.calls] == [2, 2]
    assert all("prompt_cache_key" not in call.kwargs for call in model.calls)


# ------------------------------------------------------------------ the session, unit level

SYSTEM = Message("system", "plan")


def _payload(round_index: int, **extra: Any) -> dict[str, Any]:
    return {"round_index": round_index, "objective": "o" * 400,
            "ledger": [{"id": f"i{n}", "end": "completed"} for n in range(1, round_index)],
            **extra}


def _start(session: PlannerRoundSession, round_index: int, *, payload=None, system=SYSTEM,
           run_id="run-1", fits=lambda _messages, _share: True, compacted=False,
           recorded=None, instructions=()):
    payload = payload if payload is not None else _payload(round_index)
    content = "{}" if compacted else json.dumps(payload, ensure_ascii=False)
    turn = session.open(run_id)
    turn.start([system, Message("user", content)], payload, round_index=round_index,
               resumable=True, fits=fits, recorded=recorded, instructions=instructions)
    return turn


def _finish(turn, text: str = "decision", *, sent_as_written: bool = True,
            decision=None) -> None:
    turn.accept(text, sent_as_written=sent_as_written, decision=decision)
    turn.close()


class SessionClient:
    """What a session-resuming client tells the planner, and what it was asked to release."""

    resumes_sessions = True

    def __init__(self) -> None:
        self.held = True
        self.released: list[str] = []

    def holds_session(self, key: str) -> bool:
        return self.held

    def release_sessions(self, key: str) -> None:
        self.released.append(key)


def _session(**kwargs: Any) -> PlannerRoundSession:
    return PlannerRoundSession(SimpleNamespace(resumes_sessions=True), **kwargs)


def test_the_number_of_rounds_on_one_whole_state_is_bounded():
    assert MAX_DELTA_ROUNDS == 8
    session = _session(max_delta_rounds=2)
    continued = []
    for round_index in range(1, 7):
        turn = _start(session, round_index)
        continued.append(turn.continued)
        _finish(turn)
    assert continued == [False, True, True, False, True, True]


@pytest.mark.parametrize(
    "change",
    [
        {"system": Message("system", "another prompt")},
        {"run_id": "run-2"},
        {"round_index": 1},
        {"round_index": 3},
        {"recorded": "what the engine kept instead"},
        {"fits": lambda _messages, _share: False},
        {"compacted": True},
        {"payload": {"round_index": 2, "objective": "x" * 400, "ledger": "replaced"}},
    ],
    ids=["system prompt", "run", "round not later", "round skipped", "decision not recorded",
         "budget", "compacted state", "large change"],
)
def test_a_round_that_cannot_extend_the_previous_one_sends_its_whole_state(change):
    session = _session()
    _finish(_start(session, 1), decision="the decision as returned")
    turn = _start(session, **{"round_index": 2, "recorded": "the decision as returned",
                              **change})
    assert not turn.continued and len(turn.messages) == 2
    run_id = change.get("run_id", "run-1")
    assert turn.prompt_cache_key == session.cache_key(run_id)  # the run's own scope
    assert (run_id == "run-1") == (turn.prompt_cache_key == session.cache_key("run-1"))


def test_the_engine_record_of_the_previous_decision_lets_the_round_continue():
    session = _session()
    _finish(_start(session, 1), decision=("continue", "round 1", ("i1",)))
    assert _start(session, 2, recorded=("continue", "round 1", ("i1",))).continued


GUIDED = {
    "xss_guidance": "Probe every reflected parameter.",
    "nested": {"login_guidance": "x"},
    # Guidance held as list items, and as a field of a record in a list.
    "route_guidance": ["item A", "item C"],
    "records": [{"id": "r1", "guidance": "A"}],
}


@pytest.mark.parametrize(
    ("after", "continued"),
    [
        ({**GUIDED, "xss_guidance": None}, False),
        ({**GUIDED, "nested": {}}, False),
        ({key: value for key, value in GUIDED.items() if key != "nested"}, False),
        ({**GUIDED, "xss_guidance": "Probe stored parameters only."}, False),
        ({**GUIDED, "route_guidance": ["item B", "item C"]}, False),
        ({**GUIDED, "records": [{"id": "r1", "guidance": "B"}]}, False),
        ({**GUIDED, "route_guidance": ["item A", "item C", "item D"],
          "sqli_guidance": "Added this round."}, True),
        (GUIDED, True),
    ],
    ids=["removed", "nested removed", "parent removed", "replaced", "item replaced in its slot",
         "record field replaced in its slot", "only added", "kept"],
)
def test_a_removed_guidance_field_is_never_carried_by_the_conversation(after, continued):
    session = _session()
    _finish(_start(session, 1, payload=_payload(1, **GUIDED)))
    after = {key: value for key, value in after.items() if value is not None}
    turn = _start(session, 2, payload=_payload(2, **after))
    assert turn.continued is continued
    if not continued:
        # The whole state of this round: the revoked text is in nothing the model is sent.
        (system, state) = turn.messages
        assert system == SYSTEM and json.loads(state.content) == _payload(2, **after)
    else:
        assert same_json(read_state(turn.messages), _payload(2, **after))
        update = json.loads(turn.messages[-1].content)[UPDATE]
        named = [change for change in update["changes"] if "guidance" in str(change["path"])]
        assert named == ([] if after == GUIDED else [
            {"op": "append", "path": ["route_guidance"], "items": ["item D"]},
            {"op": "set", "path": ["sqli_guidance"], "value": "Added this round."}])


def test_the_update_prompt_says_a_removed_field_no_longer_applies():
    text = load_prompt("planner/round_update.md")
    assert "one that a change removes no longer applies" in text
    assert "includes every guidance field" in text
    assert "guidance field of the earlier state still appl" not in text


def test_a_session_the_client_no_longer_keeps_is_not_extended_and_rebases_release():
    client = SessionClient()
    session = PlannerRoundSession(client)
    first = _start(session, 1)
    key = session.cache_key("run-1")
    assert client.released == [key]  # a whole state supersedes whatever the run had
    _finish(first)
    second = _start(session, 2)
    assert second.continued and client.released == [key]
    assert second.rebase() and client.released == [key, key]  # rebase inside the round
    _finish(second)
    client.held = False  # compacted by the CLI, lost, or replaced by newer sessions
    third = _start(session, 3)
    assert not third.continued and client.released == [key, key, key]
    _finish(third)
    client.held = True
    assert _start(session, 4).continued


def test_a_run_that_switches_to_planner_tools_releases_its_conversation():
    client = SessionClient()
    session = PlannerRoundSession(client)
    _finish(_start(session, 1))
    key = session.cache_key("run-1")
    released = len(client.released)
    turn = session.open("run-1")
    snapshot = [SYSTEM, Message("user", json.dumps(_payload(2)))]
    # resumable=False is how Planner.decide starts a round that has planner tools.
    assert turn.start(snapshot, _payload(2), round_index=2, resumable=False,
                      fits=lambda _m, _s: True) is snapshot
    assert turn.prompt_cache_key is None and not turn.continued
    assert client.released[released:] == [key]  # the kept transcript is deleted
    _finish(turn)
    assert not _start(session, 3).continued  # and the tool round is not extended


def test_an_older_round_with_the_same_decision_does_not_stand_in_for_the_previous_one(
    snapshots,
):
    model = ResumingModel([DONE, DONE, DONE])  # no intents: nothing but the round differs
    planner = Planner(model, ToolRegistry())
    (first, second) = run_rounds(planner, 2)
    assert len(model.calls[1].messages) == 4  # round 2 extends round 1
    # The engine never recorded round 2: the last record is round 1's, identical in action,
    # summary and intent IDs to what the planner returned for round 2.
    assert (first.action, first.summary, first.intents) == (
        second.action, second.summary, second.intents)
    state = ExplorationState(run_id="run-1", round_index=2, decisions=(first,))
    planner.decide(_spec(), state)
    assert len(model.calls[2].messages) == 2
    assert json.loads(model.calls[2].messages[1].content) == snapshots[2]


@pytest.mark.parametrize("state", [None, ExplorationState(run_id="")], ids=["no state", "no id"])
def test_calls_without_a_run_id_never_share_a_conversation_or_scope(snapshots, state):
    model = ResumingModel([go(1), go(1), go(1)])
    planner = Planner(model, ToolRegistry())
    for _ in range(3):  # three unrelated callers, none of which names a run
        planner.decide(_spec(), state)
    assert [(len(call.messages), call.kwargs) for call in model.calls] == [(2, {})] * 3
    assert planner._round_session.cache_key("plan") is None
    # A named run on the same planner still gets its conversation.
    named = ResumingModel([go(1), go(2)])
    run_rounds(Planner(named, ToolRegistry()), 2)
    assert len(named.calls[1].messages) == 4 and named.calls[1].key


def test_the_oldest_run_is_dropped_and_its_sessions_released():
    client = SessionClient()
    session = PlannerRoundSession(client)
    _finish(_start(session, 1, run_id="run-0"))
    first_key = session.cache_key("run-0")
    for number in range(1, MAX_RUNS + 1):
        _finish(_start(session, 1, run_id=f"run-{number}"))
    assert session.cache_key("run-0") is None and client.released.count(first_key) == 2
    again = _start(session, 2, run_id="run-0")
    assert not again.continued and again.prompt_cache_key not in (None, first_key)


def test_the_budget_check_sees_the_continued_messages_and_the_session_share():
    session = _session()
    _finish(_start(session, 1))
    seen = []
    turn = _start(session, 2, fits=lambda messages, share: seen.append((len(messages), share))
                  or True)
    assert turn.continued and seen == [(4, SESSION_BUDGET_SHARE)]


@pytest.mark.parametrize("ending", ["compacted", "projected", "discarded", "not accepted"])
def test_a_round_the_model_did_not_read_whole_is_not_extended(ending):
    session = _session()
    turn = _start(session, 1, compacted=ending == "compacted")
    if ending == "discarded":
        turn.discard()
    if ending == "not accepted":
        turn.close()
    else:
        _finish(turn, sent_as_written=ending != "projected")
    assert not _start(session, 2).continued


def test_rebase_keeps_what_the_round_added_and_the_next_round_extends_it():
    session = _session()
    _finish(_start(session, 1))
    turn = _start(session, 2)
    whole = [SYSTEM, Message("user", json.dumps(_payload(2)))]
    added = [Message("assistant", "bad"), Message("user", "was rejected")]
    turn.messages.extend(added)
    sent = turn.messages

    assert turn.rebase() is True
    assert sent is turn.messages and sent == [*whole, *added]  # in place
    assert turn.rebase() is False and not turn.continued
    _finish(turn, "good")
    following = _start(session, 3)
    assert following.continued
    assert following.messages[:-1] == [*whole, *added, Message("assistant", "good")]
    assert same_json(read_state(following.messages), _payload(3))


def test_a_round_abandoned_at_its_deadline_cannot_be_extended_or_accepted_later():
    session = _session()
    _finish(_start(session, 1))
    abandoned = _start(session, 2)
    assert abandoned.continued
    # The engine stopped waiting and asks again while the first call is still running.
    retry = _start(session, 2)
    assert not retry.continued
    _finish(abandoned, "late decision")  # the abandoned call returns now
    _finish(retry, "kept decision")
    following = _start(session, 3)
    assert following.messages[-2] == Message("assistant", "kept decision")
    assert all(message.content != "late decision" for message in following.messages)


def test_a_model_without_resume_gets_an_inert_turn():
    session = PlannerRoundSession(ScriptedClient([]))
    snapshot = [SYSTEM, Message("user", json.dumps(_payload(1)))]
    turn = session.open("r")
    assert turn.start(snapshot, _payload(1), round_index=1, resumable=True,
                      fits=lambda _m, _s: True) is snapshot
    _finish(turn)
    assert turn.prompt_cache_key is None and not _start(session, 2).continued


# ------------------------------------------------------------------ intent-lineage engine run


@dataclass
class Seen:
    round_index: int
    messages: list[Message]
    state: dict[str, Any]
    key: str | None


class ResumingRoundPlanner(RoundPlanner):
    """`RoundPlanner` that declares session resume and reads the round from the conversation."""

    resumes_sessions = True

    def __init__(self, rounds, refuse=None) -> None:
        super().__init__(rounds)
        self.refuse = refuse
        self.seen: list[Seen] = []

    def complete(self, messages, tools, *, prompt_cache_key=None):
        state = read_state(messages)
        if not state or "round_index" not in state or "request_index" in state:
            return super().complete(messages, tools)
        seen = Seen(state["round_index"], list(messages), state, prompt_cache_key)
        with self._lock:
            self.calls.append((list(messages), list(tools)))
            self.seen.append(seen)
        if self.refuse is not None and self.refuse(seen):
            return REFUSAL
        intents = self.rounds.get(seen.round_index)
        return _text(LINEAGE_COMPLETE if intents is None else _continue(intents))


def test_a_lineage_run_past_the_fold_window_adds_up_to_the_host_state_every_round(snapshots):
    model = ResumingRoundPlanner(_fill(9))
    result, _events, worker = _run(model)
    plain = RoundPlanner(_fill(9))
    _plain_result, _plain_events, plain_worker = _run(plain)
    expected = snapshots[:10]  # the second run builds the same ten states again

    assert [seen.round_index for seen in model.seen] == list(range(1, 11))
    assert result.stop_reason is not EngineStopReason.PLANNER_ERROR
    assert worker.started == plain_worker.started  # the same run either way
    for seen, state in zip(model.seen, expected, strict=True):
        assert same_json(seen.state, state), seen.round_index
    # Rounds 5 and later fold older ledger cards in place; the updates carried that too.
    assert FOLDED_SUMMARY_KEY in model.seen[-1].state
    assert len(model.seen[0].messages) == 2
    # Rounds 2-9 extend round 1 (MAX_DELTA_ROUNDS of them); round 10 is whole again.
    for earlier, later in zip(model.seen[:8], model.seen[1:9], strict=True):
        assert later.messages[: len(earlier.messages)] == earlier.messages
        assert is_update(later.messages[-1])
    assert MAX_DELTA_ROUNDS == 8 and len(model.seen[9].messages) == 2
    assert len({seen.key for seen in model.seen}) == 1 and model.seen[0].key


def test_a_refusal_in_a_continued_round_retries_on_the_minimal_whole_state_then_resets(
    snapshots,
):
    def refuse(seen: Seen) -> bool:
        return seen.round_index == 8 and _is_full_view(seen.state)

    model = ResumingRoundPlanner(_fill(9), refuse)
    result, events, worker = _run(model)
    by_round: dict[int, list[Seen]] = {}
    for seen in model.seen:
        by_round.setdefault(seen.round_index, []).append(seen)

    refused, minimal = by_round[8]
    assert len(refused.messages) > 2 and is_update(refused.messages[-1])
    # The retry is the two-message minimal form: no earlier round, no update.
    assert [message.role for message in minimal.messages] == ["system", "user"]
    assert not _is_full_view(minimal.state)
    (event,) = _retries(events)
    assert event.round_index == 8 and event.data["retrying"] is True
    assert event.data["payload_chars_before"] == len(
        json.dumps(snapshots[7], ensure_ascii=False))  # the whole state of round 8
    # A minimal state is never extended: round 9 is whole again, round 10 extends round 9.
    (ninth,) = by_round[9]
    assert len(ninth.messages) == 2 and _is_full_view(ninth.state)
    (tenth,) = by_round[10]
    assert tenth.messages[: len(ninth.messages)] == ninth.messages
    assert "fill8" in worker.started and "fill9" in worker.started
    assert result.stop_reason is not EngineStopReason.PLANNER_ERROR


# ------------------------------------------------------------------ over the Claude Code CLI


@pytest.fixture
def cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeCli:
    monkeypatch.delenv("HARNESS_CLAUDE_CLI_BIN", raising=False)
    root = tmp_path / "fake-cli"
    root.mkdir()
    fake = FakeCli(root)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(fake.config))
    return fake


def reply(response: ModelResponse, **extra: Any) -> dict[str, Any]:
    return {"result": text_result(response.message.content, **extra)}


def cli_state(seen: dict[str, Any]) -> list[dict[str, Any]]:
    return conversation(seen["stdin"])


def test_engine_rounds_resume_one_cli_session_and_send_only_the_state_update(
    cli, tmp_path, snapshots
):
    cli.script(reply(go(1)), reply(go(2)), reply(DONE), {"result": text_result(FINAL)})
    run_dir = tmp_path / "run"
    capture = ExchangeCapture(run_dir)
    raw = cli.client(capture_transport=True)
    model = ExchangeCapture.bind(raw, capture)
    worker = FakeWorker()
    # Each engine round runs on its own thread: the session is found by the planner's key.
    result = ExplorationEngine(Planner(model, ToolRegistry()), worker).run(_spec())

    assert result.rounds_decided == 3 and worker.executed == ["i1", "i2"]
    first, second, third, *later = cli.invocations
    flag, session_id = session_arg(first["argv"])
    assert flag == "--session-id"
    assert session_arg(second["argv"]) == session_arg(third["argv"]) == ("--resume", session_id)
    assert all(session_arg(seen["argv"])[1] != session_id for seen in later)  # final synthesis

    (whole,) = cli_state(first)
    state = json.loads(whole["content"])
    assert state == snapshots[0]
    for seen, expected in zip((second, third), snapshots[1:3], strict=True):
        (line,) = cli_state(seen)  # nothing but the update is sent
        assert line["role"] == "user"
        state = apply_state_delta(state, json.loads(line["content"])[UPDATE]["changes"])
        assert same_json(state, expected)
        assert len(seen["stdin"]) < len(first["stdin"]) / 2
    # The private exchange log records each request as it was sent.
    assert not capture.failed
    rows = [row for row in read_exchanges(run_dir) if row["phase"] == "planner_decision"]
    assert [json.loads(base64.b64decode(row["request_body"]))["stdin"] for row in rows] == [
        seen["stdin"] for seen in (first, second, third)]
    raw.close()
    assert cli.transcripts == []


def test_cli_retries_inside_a_round_leave_one_session_the_next_round_resumes(cli, snapshots):
    cli.script(
        reply(go(1)), reply(INVALID), reply(CUT, stop_reason="max_tokens"), reply(go(2)),
        reply(go(3)),
    )
    client = cli.client()
    decisions = run_rounds(Planner(client, ToolRegistry()), 3)
    first, updated, corrected, renewed, third = cli.invocations

    assert decisions[1].planner_steps == 3
    flag, session_a = session_arg(first["argv"])
    assert flag == "--session-id"
    # The update and the correction of the rejected decision both resume round 1's session.
    assert session_arg(updated["argv"]) == session_arg(corrected["argv"]) == (
        "--resume", session_a)
    (correction,) = cli_state(corrected)
    assert correction["role"] == "user" and "was rejected" in correction["content"]
    # The truncated reply is dropped, so the session that holds it cannot continue: one new
    # session receives the conversation as the planner keeps it.
    flag, session_b = session_arg(renewed["argv"])
    assert flag == "--session-id" and session_b != session_a
    lines = cli_state(renewed)
    assert [line["role"] for line in lines] == [
        "user", "assistant", "user", "assistant", "user", "user"]
    assert lines[-1]["content"] == iterative._LENGTH_RECOVERY_NUDGE
    assert CUT.message.content not in renewed["stdin"]
    assert same_json(read_state(lines), snapshots[1])
    # Round 3 resumes that session with its update alone; the stale transcript is gone.
    assert session_arg(third["argv"]) == ("--resume", session_b)
    (line,) = cli_state(third)
    assert same_json(
        apply_state_delta(snapshots[1], json.loads(line["content"])[UPDATE]["changes"]),
        snapshots[2],
    )
    assert cli.transcripts == [session_b]
    client.close()


def test_cli_context_limit_and_a_lost_session_both_recover_without_stale_state(cli, snapshots):
    too_long = {
        "result": {
            "type": "result", "subtype": "success", "is_error": True,
            "api_error_status": 400, "result": "API Error: 400 prompt is too long",
        },
        "exit": 1,
    }
    cli.script(reply(go(1)), too_long, reply(go(2)), reply(go(3)), reply(go(3)), reply(go(4)))
    client = cli.client()
    planner = Planner(client, ToolRegistry())
    decisions = run_rounds(planner, 2)
    first, refused, rebased = cli.invocations

    session_a = session_arg(first["argv"])[1]
    assert session_arg(refused["argv"]) == ("--resume", session_a)
    # Rebase: a new session that holds the whole state of round 2 and nothing else.
    flag, session_b = session_arg(rebased["argv"])
    assert flag == "--session-id" and session_b != session_a
    (whole,) = cli_state(rebased)
    assert json.loads(whole["content"]) == snapshots[1]
    assert decisions[1].planner_steps == 2
    assert cli.transcripts == [session_b]

    # The CLI loses the transcript between rounds (a cleaned configuration directory).
    for transcript in cli.config.glob("projects/*/*.jsonl"):
        transcript.unlink()
    decisions.append(planner.decide(_spec(), next_state(decisions)))
    lost, resent = cli.invocations[3:]
    assert session_arg(lost["argv"]) == ("--resume", session_b)
    flag, session_c = session_arg(resent["argv"])
    assert flag == "--session-id" and session_c not in (session_a, session_b)
    lines = cli_state(resent)
    assert [line["role"] for line in lines] == ["user", "assistant", "user"]
    assert same_json(read_state(lines), snapshots[2])

    planner.decide(_spec(), next_state(decisions))
    following = cli.invocations[5]
    assert session_arg(following["argv"]) == ("--resume", session_c)
    (line,) = cli_state(following)
    assert same_json(
        apply_state_delta(snapshots[2], json.loads(line["content"])[UPDATE]["changes"]),
        snapshots[3],
    )
    assert cli.transcripts == [session_c]
    client.close()


def compacted_reply(response: ModelResponse) -> dict[str, Any]:
    """The CLI's event stream of a call during which it compacted the session."""
    events = [
        {"type": "system", "subtype": "init"},
        {"type": "system", "subtype": "compact_boundary",
         "compact_metadata": {"trigger": "auto", "pre_tokens": 181234}},
        text_result(response.message.content),
    ]
    return {"stdout": "\n".join(json.dumps(event) for event in events)}


def test_a_session_the_cli_compacted_is_dropped_and_the_next_round_sends_the_whole_state(
    cli, snapshots
):
    cli.script(reply(go(1)), compacted_reply(go(2)), reply(go(3)), reply(go(4)))
    client = cli.client()
    decisions = run_rounds(Planner(client, ToolRegistry()), 4)
    first, compacted, whole, following = cli.invocations

    assert decisions[1].summary == "round 2"  # the reply of the compacted call is still used
    session_a = session_arg(first["argv"])[1]
    assert session_arg(compacted["argv"]) == ("--resume", session_a)
    # The CLI's transcript no longer holds rounds 1-2 as sent: round 3 is not an update on it.
    flag, session_b = session_arg(whole["argv"])
    assert flag == "--session-id" and session_b != session_a
    (line,) = cli_state(whole)
    assert json.loads(line["content"]) == snapshots[2]
    assert UPDATE not in whole["stdin"]
    assert cli.transcripts == [session_b]
    # Without a compaction the next round is an update on the new session again.
    assert session_arg(following["argv"]) == ("--resume", session_b)
    (line,) = cli_state(following)
    assert same_json(
        apply_state_delta(snapshots[2], json.loads(line["content"])[UPDATE]["changes"]),
        snapshots[3],
    )
    client.close()


def test_a_routine_rebase_deletes_the_transcripts_of_the_conversation_it_replaces(
    cli, tmp_path, snapshots
):
    cli.script(*(reply(go(n)) for n in range(1, 6)))
    raw = cli.client(capture_transport=True)
    planner = Planner(ExchangeCapture.bind(raw, ExchangeCapture(tmp_path / "run")), ToolRegistry())
    planner._round_session.max_delta_rounds = 1  # the 8-round limit, reached after one update
    kept = []
    state = ExplorationState(run_id="run-1")
    for _ in range(5):
        decision = planner.decide(_spec(), state)
        state = replace(state, round_index=state.round_index + 1,
                        decisions=(*state.decisions, decision))
        kept.append(cli.transcripts)

    sessions = [session_arg(seen["argv"]) for seen in cli.invocations]
    (a, b, c) = (sessions[0][1], sessions[2][1], sessions[4][1])
    assert sessions == [("--session-id", a), ("--resume", a), ("--session-id", b),
                        ("--resume", b), ("--session-id", c)]
    assert len({a, b, c}) == 3
    for index in (2, 4):  # each rebase is the whole state of its round
        (line,) = cli_state(cli.invocations[index])
        assert json.loads(line["content"]) == snapshots[index]
    # Never more than the one transcript the run can still resume.
    assert kept == [[a], [a], [b], [b], [c]]
    raw.close()
    assert cli.transcripts == []


def test_two_runs_on_one_planner_and_client_never_share_or_delete_a_cli_session(cli, snapshots):
    cli.script(*(reply(go(n)) for n in (1, 1, 2, 2, 3, 3)))
    client = cli.client()
    planner = Planner(client, ToolRegistry())
    # The same objective: both runs' first messages are byte-identical, which is what made
    # one run's whole state delete the other's session when they shared a scope.
    states = {run: ExplorationState(run_id=run) for run in ("run-a", "run-b")}
    for _ in range(3):
        for run, state in states.items():
            decision = planner.decide(_spec(), state)
            states[run] = replace(state, round_index=state.round_index + 1,
                                  decisions=(*state.decisions, decision))
    sessions = [session_arg(seen["argv"]) for seen in cli.invocations]
    (flag_a, a), (flag_b, b) = sessions[:2]
    assert (flag_a, flag_b) == ("--session-id", "--session-id") and a != b
    assert sessions[2:] == [("--resume", a), ("--resume", b)] * 2
    for seen in cli.invocations[2:]:
        (line,) = cli_state(seen)  # each later round is the update alone
        assert UPDATE in line["content"]
    assert cli.transcripts == sorted([a, b])
    keys = {run: planner._round_session.cache_key(run) for run in states}
    assert keys["run-a"] != keys["run-b"]
    assert all(validate_prompt_cache_key(key) == key for key in keys.values())
    client.close()
