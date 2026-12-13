"""Iter43 C-10: the planner request as the client receives it (RFC 6.2, rules D and R).

Contract owners: `discovery_release.planner_release_stamp` and rule D in the planner payload
(`planner/iterative.py`), the release stamp of `planner/round_session.py` and its use in
`Planner.decide` (`planner/planning.py`). What a user would observe if it broke: a value the
host withdrew, or one it never released, is sent to the provider again inside an earlier state
message or inside the planner's own earlier decision text.

Every assertion reads the messages the scripted client was given, for a client that resumes
sessions and for one that replays the transcript.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
from discovery_release_support import record
from test_engine import _decision_json, _intent_dict
from test_planner_replay_session import Events, ReplayModel
from test_planner_round_session import ResumingModel, _spec

from base_harness.planner import Planner, iterative
from base_harness.tools import ToolRegistry
from base_harness.types import (
    DiscoveryReleaseState,
    ExplorationState,
    IntentExecutionSummary,
    StopReason,
)

MARKER_URL = "https://t.test/MRK-planner-91"
UPDATE = '{"planner_state_update"'


@pytest.fixture(autouse=True)
def no_backoff(monkeypatch) -> None:
    monkeypatch.setattr(iterative, "_in_round_retry_sleep", lambda _delay: None)


class Releasing(ResumingModel):
    def __init__(self, replies) -> None:
        super().__init__(replies)
        self.released: list[str] = []

    def release_sessions(self, key: str) -> None:
        self.released.append(key)


def _decision(n: int, summary: str):
    return _decision_json("continue", summary, [_intent_dict(f"i{n}", max_steps=1)])


def _summary(*discoveries) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        "i0", "w0", 0, "seed", "", StopReason.COMPLETED, "done", 1, 1,
        discoveries=tuple(discoveries),
    )


def _drive(model, states: list[ExplorationState], events: Events | None = None):
    """Decide one round per state; each state carries the decisions recorded so far."""
    planner = Planner(model, ToolRegistry())
    decisions = []
    for index, state in enumerate(states):
        state = replace(state, round_index=index, decisions=tuple(decisions))
        decision = planner.decide(
            _spec(), state, run_id="run-c10",
            **({"event_sink": events} if events is not None else {}),
        )
        decisions.append(decision)
    return decisions


def _contents(call) -> str:
    return "\n".join(message.content for message in call.messages)


def _is_snapshot(call) -> bool:
    return [m.role for m in call.messages] == ["system", "user"]


def _prior_summary(call, position: int) -> str:
    state = json.loads(call.messages[1].content)
    return state["prior_decisions"][position]["summary"]


RELEASED = DiscoveryReleaseState()


def _cases():
    shown = record(MARKER_URL)
    long = record("https://t.test/" + "L" * 1985)  # 2,000 chars; the planner sees 300
    other = record("https://t.test/unrelated")
    return {
        # (a) Withdrawal: shown in round 1, the summary quotes it, then withheld.
        "withdrawal": (
            [
                ExplorationState("run-c10", summaries=(_summary(shown),),
                                 discovery_release=RELEASED),
                ExplorationState("run-c10", summaries=(_summary(shown),),
                                 discovery_release=DiscoveryReleaseState(
                                     frozenset({shown.discovery_id}), False, 1)),
            ],
            f"followed {MARKER_URL}", MARKER_URL,
        ),
        # (b) The summary quotes exactly the 300 chars the planner was shown.
        "preview": (
            [
                ExplorationState("run-c10", summaries=(_summary(long),),
                                 discovery_release=RELEASED),
                ExplorationState("run-c10", summaries=(_summary(long),),
                                 discovery_release=DiscoveryReleaseState(
                                     frozenset({long.discovery_id}), False, 1)),
            ],
            f"followed {long.value[:300]}", long.value[:300],
        ),
        # (c) Never released: the planner wrote the URL itself; a worker then recorded it
        # while coverage was unverified. No withdrawal: the counter stays 0.
        "never_released": (
            [
                ExplorationState("run-c10", discovery_release=RELEASED),
                ExplorationState("run-c10", summaries=(_summary(shown),),
                                 discovery_release=DiscoveryReleaseState(suspended=True)),
            ],
            f"try {MARKER_URL}", MARKER_URL,
        ),
        # Twin A: nothing withheld; the round continues and the summary is unchanged.
        "twin_a": (
            [
                ExplorationState("run-c10", summaries=(_summary(shown),),
                                 discovery_release=RELEASED),
                ExplorationState("run-c10", summaries=(_summary(shown),),
                                 discovery_release=RELEASED),
            ],
            f"followed {MARKER_URL}", None,
        ),
        # Twin B: another record is withdrawn; the summary does not quote it.
        "twin_b": (
            [
                ExplorationState("run-c10", summaries=(_summary(shown, other),),
                                 discovery_release=RELEASED),
                ExplorationState("run-c10", summaries=(_summary(shown, other),),
                                 discovery_release=DiscoveryReleaseState(
                                     frozenset({other.discovery_id}), False, 1)),
            ],
            f"followed {MARKER_URL}", None,
        ),
    }


@pytest.mark.parametrize("client", ["resuming", "replay"])
@pytest.mark.parametrize("case", ["withdrawal", "preview", "never_released"])
def test_c10_no_message_of_the_next_request_carries_the_needle(client, case):
    states, first_summary, needle = _cases()[case]
    replies = [_decision(1, first_summary), _decision(2, "next")]
    model = Releasing(replies) if client == "resuming" else ReplayModel(replies)
    events = Events()
    _drive(model, states, events)
    second = model.calls[1]
    assert _is_snapshot(second)
    assert needle not in _contents(second)
    assert _prior_summary(second, 0) == "[withheld]"
    if client == "resuming":
        assert model.released  # the superseded conversation's sessions were released
    else:
        assert [shape["mode"] for shape in events.shapes()][-1] == "snapshot"


@pytest.mark.parametrize("client", ["resuming", "replay"])
def test_c10_twins_keep_the_summary_and_a_withdrawal_still_resets(client):
    states, first_summary, _ = _cases()["twin_a"]
    model_a = (Releasing if client == "resuming" else ReplayModel)(
        [_decision(1, first_summary), _decision(2, "next")]
    )
    _drive(model_a, states)
    second = model_a.calls[1]
    assert not _is_snapshot(second)  # continued: the update is sent after the transcript
    assert any(m.content.startswith(UPDATE) for m in second.messages)
    assert first_summary in _contents(second)

    states, first_summary, _ = _cases()["twin_b"]
    model_b = (Releasing if client == "resuming" else ReplayModel)(
        [_decision(1, first_summary), _decision(2, "next")]
    )
    _drive(model_b, states)
    second = model_b.calls[1]
    assert _is_snapshot(second)
    assert _prior_summary(second, 0) == first_summary


@pytest.mark.parametrize("client", ["resuming", "replay"])
def test_c10_a_suspension_that_ends_sends_one_snapshot_then_continues(client):
    states, first_summary, needle = _cases()["never_released"]
    shown = states[1].summaries
    states = [
        *states,
        ExplorationState("run-c10", summaries=shown, discovery_release=RELEASED),
        ExplorationState("run-c10", summaries=shown, discovery_release=RELEASED),
    ]
    model = (Releasing if client == "resuming" else ReplayModel)([
        _decision(1, first_summary), _decision(2, "two"), _decision(3, "three"),
        _decision(4, "four"),
    ])
    _drive(model, states)
    third, fourth = model.calls[2], model.calls[3]
    assert _is_snapshot(third) and _prior_summary(third, 0) == first_summary
    assert not _is_snapshot(fourth)


@pytest.mark.parametrize("bug29_layers", [False, True], ids=["stamp only", "all layers"])
def test_c10_a_stamp_of_the_counter_alone_would_continue_the_never_released_case(
    monkeypatch, bug29_layers,
):
    """Mutation check: with `scrubbed` dropped from the stamp the raw summary is re-sent.

    Since BUG-29 two more checks of `round_session` guard the same case on their own: the
    withheld record IDs must equal the base's, and replayed model text is checked against
    rule D's needles. With only the stamp mutated the request is still a snapshot; with
    those disabled as well the raw summary is re-sent, so each layer is shown to matter.
    """
    from base_harness.planner import planning

    states, first_summary, needle = _cases()["never_released"]
    monkeypatch.setattr(
        planning, "planner_release_stamp",
        lambda state: (
            state.discovery_release.withdrawals if state.discovery_release else 0, frozenset()
        ),
    )
    if bug29_layers:
        monkeypatch.setattr(planning, "withheld_ids", lambda state: frozenset())
        monkeypatch.setattr(planning, "withholding", lambda state: lambda text: False)
    model = Releasing([_decision(1, first_summary), _decision(2, "next")])
    _drive(model, states)
    if bug29_layers:
        assert needle in _contents(model.calls[1])
    else:
        assert _is_snapshot(model.calls[1]) and needle not in _contents(model.calls[1])
