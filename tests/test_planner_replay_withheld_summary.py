"""BUG-29: a replayed planner conversation survives a decision summary that rule D withholds.

Contract owners: `planner/round_session.py` (`RoundTurn._withheld_transcript`, the narrow path
of Iter43 rule R for a transcript-replay client) and its inputs from `Planner.decide`
(`planner/planning.py`: `release_stamp`, `withheld`). Observed in the live run
`bank-full-checklist-basalt-qwen4-c1-coverage-8edbb858`: from round 9 on the run was suspended
with the same 20 (later 21) records withheld, and almost every planner summary quoted one of
their routes. Each new decision then entered rule D's `scrubbed` set, the stamp of every round
differed from its base by exactly that one round, and 45 of the 58 planner requests in rounds
9 to 42 were snapshots: no prefix-cache reuse for 34 rounds.

What a user would observe if it broke: either every round is a snapshot again (cost, latency),
or the withheld text of a summary reaches the provider again inside the planner's own earlier
reply (a rule D leak). Every assertion reads the messages the scripted client was given.
"""

from __future__ import annotations

import json
from dataclasses import replace
from urllib.parse import quote

import pytest
from discovery_release_support import record
from test_discovery_planner_request import Releasing, _contents, _decision, _summary
from test_engine import _decision_json, _intent_dict
from test_planner_replay_session import Events, ReplayModel
from test_planner_round_session import _spec, _text

from base_harness.planner import Planner, iterative
from base_harness.planner.round_session import SHAPE_DELTA, SHAPE_SNAPSHOT
from base_harness.tools import ToolRegistry
from base_harness.types import DiscoveryReleaseState, ExplorationState

MARKER = "https://t.test/api/MRK-bug29"
UPDATE = '{"planner_state_update"'
SUSPENDED = DiscoveryReleaseState(suspended=True)
ROUNDS = 8  # the provider file's cross_round_delta_rounds in 8edbb858


@pytest.fixture(autouse=True)
def no_backoff(monkeypatch) -> None:
    monkeypatch.setattr(iterative, "_in_round_retry_sleep", lambda _delay: None)


def _drive(model, states, events=None):
    """Decide one round per state; each state carries the decisions recorded so far."""
    planner = Planner(model, ToolRegistry())
    decisions = []
    for index, state in enumerate(states):
        state = replace(state, round_index=index, decisions=tuple(decisions))
        decisions.append(planner.decide(
            _spec(), state, run_id="run-bug29",
            **({"event_sink": events} if events is not None else {}),
        ))
    return decisions


def _suspended(rounds: int, *records):
    """The 8edbb858 shape: every round withholds the same records (coverage unverified)."""
    summaries = (_summary(*(records or (record(MARKER),))),)
    return [ExplorationState("run-bug29", summaries=summaries, discovery_release=SUSPENDED)
            for _ in range(rounds)]


def _quoting(n: int):
    """Round `n`'s decision; its summary quotes the withheld route, as in 8edbb858."""
    return _decision(n, f"round {n}: follow up {MARKER} with the next worker")


def _common_chars(earlier, later) -> int:
    """Characters of the messages `later` repeats unchanged, position by position."""
    total = 0
    for old, new in zip(earlier.messages, later.messages, strict=False):
        if old != new:
            break
        total += len(new.content)
    return total


def _assistant_summaries(call) -> list[str]:
    return [json.loads(m.content)["summary"] for m in call.messages if m.role == "assistant"]


def test_replay_stays_delta_while_each_summary_quotes_an_already_withheld_route():
    model = ReplayModel([_quoting(n) for n in range(1, ROUNDS + 1)], rounds=ROUNDS)
    events = Events()
    _drive(model, _suspended(ROUNDS), events)

    shapes = events.shapes()
    # Before the fix: ["snapshot"] * 8. Now one snapshot, then the rounds it may extend.
    assert [s["mode"] for s in shapes] == [SHAPE_SNAPSHOT] + [SHAPE_DELTA] * (ROUNDS - 1)
    assert [s["delta_rounds"] for s in shapes] == list(range(ROUNDS))
    for call in model.calls:
        # Rule D: the quoted route never reaches the provider, in a state or in a reply.
        assert MARKER not in _contents(call)
    assert len(model.calls) == len(shapes) == ROUNDS
    pairs = zip(model.calls[:-1], model.calls[1:], shapes[1:], strict=True)
    for earlier, later, shape in pairs:
        assert later.messages[-1].content.startswith(UPDATE)
        assert set(_assistant_summaries(later)) == {"[withheld]"}
        # The logged prefix is what the request really repeats of the previous one: all of
        # it except the previous reply, which is replayed with its summary withheld.
        assert shape["prefix_chars"] == _common_chars(earlier, later)
        assert shape["prefix_chars"] == sum(len(m.content) for m in earlier.messages)
        assert shape["total_chars"] == sum(len(m.content) for m in later.messages)
    last = model.calls[-1]
    changes = json.loads(last.messages[-1].content)["planner_state_update"]["changes"]
    assert "[withheld]" in json.dumps(changes)  # the state lists the decision withheld too


def test_a_resuming_client_keeps_rule_r_snapshots_for_the_same_rounds():
    """A session keeps the reply as the model wrote it: it cannot be replayed withheld."""
    model = Releasing([_quoting(n) for n in range(1, 5)])
    _drive(model, _suspended(4))
    for call in model.calls:
        assert [m.role for m in call.messages] == ["system", "user"]
        assert MARKER not in _contents(call)
    assert model.released


def test_a_newly_withheld_record_still_resets_the_conversation():
    """Twin: the same rounds, but a record is newly withheld before round 2 (rule R as is)."""
    other = record("https://t.test/unrelated-bug29")
    states = _suspended(2) + _suspended(2, record(MARKER), other)
    model = ReplayModel([_quoting(n) for n in range(1, 5)], rounds=ROUNDS)
    events = Events()
    _drive(model, states, events)
    assert [s["mode"] for s in events.shapes()] == [
        SHAPE_SNAPSHOT, SHAPE_DELTA, SHAPE_SNAPSHOT, SHAPE_DELTA,
    ]
    assert all(MARKER not in _contents(call) for call in model.calls)


def _assistant_text(call) -> str:
    return "\n".join(m.content for m in call.messages if m.role == "assistant")


@pytest.mark.parametrize("summary_quotes", [True, False], ids=["rule R", "stamp equal"])
def test_a_withheld_route_nested_in_an_intent_is_withheld_literal_and_encoded(summary_quotes):
    """Review P1 1: rule D's needles, not the summary text, decide what the reply keeps."""
    encoded = quote(MARKER, safe="")
    summary = f"follow up {MARKER}" if summary_quotes else "follow up the route"
    nested = _decision_json("continue", summary, [
        _intent_dict("n1", task=f"GET {MARKER} once", max_steps=1),
        _intent_dict("n2", intent=f"Explore {encoded}", max_steps=1),
    ])
    model = ReplayModel([nested, _quoting(2)], rounds=ROUNDS)
    events = Events()
    _drive(model, _suspended(2), events)
    second = model.calls[1]
    assert [s["mode"] for s in events.shapes()] == [SHAPE_SNAPSHOT, SHAPE_DELTA]
    replayed = json.loads(next(m.content for m in second.messages if m.role == "assistant"))
    assert replayed["intents"][0]["task"] == "[withheld]"
    assert replayed["intents"][1]["intent"] == "[withheld]"
    assert replayed["summary"] == ("[withheld]" if summary_quotes else summary)
    assert MARKER not in _assistant_text(second) and encoded not in _assistant_text(second)


def test_a_rejected_draft_of_an_older_round_is_never_carried_into_a_later_collapse():
    """Review P1 2: a draft quoting the route is dropped when its own round is replayed."""
    draft = f"draft {MARKER}"
    rejected = _text(json.dumps({"action": "bogus", "summary": draft}))
    model = ReplayModel(
        [rejected, _decision(1, "clean"), _quoting(2), _quoting(3)], rounds=ROUNDS,
    )
    events = Events()
    _drive(model, _suspended(3), events)
    assert [s["mode"] for s in events.shapes()] == [
        SHAPE_SNAPSHOT, SHAPE_SNAPSHOT, SHAPE_DELTA, SHAPE_DELTA,
    ]
    for call in model.calls[2:]:  # the requests of later rounds
        assert draft not in _contents(call)
        assert MARKER not in _assistant_text(call)
    assert _assistant_summaries(model.calls[-1]) == ["clean", "[withheld]"]


def test_a_newly_withheld_note_with_an_equal_stamp_resets_the_conversation():
    """Review P1 3: other withheld IDs, same stamp: the replayed reply is not trusted."""
    note = "MRK-note-bug29"
    noted = record("https://t.test/noted-bug29", note=note)
    # Round 1's reply names the note in an intent but not in its summary: the stamp stays.
    reply = _decision_json(
        "continue", "plain", [_intent_dict("i1", task=f"use {note}", max_steps=1)],
    )
    states = _suspended(1) + _suspended(1, record(MARKER), noted)
    for client in ("replay", "resuming"):
        model = (ReplayModel([reply, _decision(2, "two")], rounds=ROUNDS)
                 if client == "replay" else Releasing([reply, _decision(2, "two")]))
        _drive(model, states)
        second = model.calls[1]
        assert [m.role for m in second.messages] == ["system", "user"], client
        assert note not in _assistant_text(second)


def test_a_summary_that_does_not_match_keeps_the_reply_as_written():
    """Twin: no new rule D match, so the stamp is equal and the reply is replayed verbatim."""
    model = ReplayModel([_decision(1, "nothing withheld here"), _decision(2, "two")],
                        rounds=ROUNDS)
    events = Events()
    _drive(model, _suspended(2), events)
    assert [s["mode"] for s in events.shapes()] == [SHAPE_SNAPSHOT, SHAPE_DELTA]
    assert _assistant_summaries(model.calls[1]) == ["nothing withheld here"]


def test_rejected_attempts_of_the_withheld_round_are_not_replayed():
    """The base round's own exchange is replaced by its withheld reply, corrections and all."""
    rejected = _text(json.dumps({"action": "bogus", "summary": f"draft {MARKER}"}))
    model = ReplayModel([rejected, _quoting(1), _quoting(2)], rounds=ROUNDS)
    events = Events()
    _drive(model, _suspended(2), events)
    second = model.calls[-1]
    assert [s["mode"] for s in events.shapes()] == [SHAPE_SNAPSHOT, SHAPE_SNAPSHOT, SHAPE_DELTA]
    assert MARKER not in _contents(second)
    assert [m.role for m in second.messages] == ["system", "user", "assistant", "user"]
    assert _assistant_summaries(second) == ["[withheld]"]


# ------------------------------------------------------------ round 2 review (649b1e3)


def test_a_fenced_reply_with_a_unicode_escaped_route_is_not_replayed():
    """Review 2 P1 1: a fenced reply hides `\\u002f`-escaped needles from a text search."""
    escaped = MARKER.replace("/", "\\u002f")
    body = json.dumps({
        "action": "continue", "summary": "plain",
        "intents": [_intent_dict("n1", task="GET ROUTE once", max_steps=1)],
    }).replace("ROUTE", escaped)
    assert MARKER not in body and escaped in body
    fenced = _text(f"```json\n{body}\n```")
    for client in ("replay", "resuming"):
        model = (ReplayModel([fenced, _decision(2, "two")], rounds=ROUNDS)
                 if client == "replay" else Releasing([fenced, _decision(2, "two")]))
        _drive(model, _suspended(2))
        assert len(model.calls) == 2, client  # the fenced reply was accepted as written
        second = model.calls[1]
        assert [m.role for m in second.messages] == ["system", "user"], client
        assert escaped not in _contents(second)


def test_a_note_added_under_the_same_withheld_id_resets_before_an_old_correction_is_replayed():
    """Review 2 P1 2: same IDs, more needles; a correction quoting the note is not replayed."""
    note = "MRK-note-same-id"
    plain = record(MARKER)
    noted = record(MARKER, note=note, worker="w2")
    assert plain.discovery_id == noted.discovery_id
    # Round 1's draft is rejected and the host's correction quotes its action verbatim.
    draft = _text(json.dumps({"action": f"bogus {note}", "summary": "draft", "intents": []}))
    model = ReplayModel(
        [draft, _decision(1, "one"), _decision(2, "two"), _decision(3, "three")], rounds=ROUNDS,
    )
    events = Events()
    states = _suspended(2, plain) + _suspended(1, plain, noted)
    _drive(model, states, events)
    corrected = model.calls[1]
    assert note in _contents(corrected)  # the correction of round 1 quotes it (not yet withheld)
    later = model.calls[2:]
    assert [s["mode"] for s in events.shapes()][2:] == [SHAPE_DELTA, SHAPE_SNAPSHOT]
    for call in later:
        assert note not in _contents(call)
    assert [m.role for m in later[-1].messages] == ["system", "user"]


@pytest.mark.parametrize("depth", [3_000, 50_000], ids=["parses", "past json's limit"])
@pytest.mark.parametrize("withheld", [False, True], ids=["no records", "records withheld"])
def test_a_deeply_nested_rejected_draft_never_fails_the_next_request(withheld, depth):
    """Review 2 P1 3: a draft nested past the recursion limit is read or fails closed.

    3,000 levels parse but overflow a recursive walk; 50,000 overflow `json.loads` itself.
    """
    nested = _text('{"action": "bogus", "x": ' + '{"a": ' * depth + "1" + "}" * depth + "}")
    states = (_suspended(2) if withheld
              else [ExplorationState("run-bug29", discovery_release=DiscoveryReleaseState())] * 2)
    model = ReplayModel([nested, _decision(1, "one"), _decision(2, "two")], rounds=ROUNDS)
    events = Events()
    _drive(model, states, events)
    assert len(model.calls) == 3
    second = model.calls[2]
    modes = [s["mode"] for s in events.shapes()]
    if withheld:  # the draft and its correction are collapsed away: the round continues
        assert modes == [SHAPE_SNAPSHOT, SHAPE_SNAPSHOT, SHAPE_DELTA]
        assert [m.role for m in second.messages] == ["system", "user", "assistant", "user"]
        assert '{"a": {"a":' not in _contents(second)
    elif depth == 3_000:  # nothing to match, nothing parsed: replayed as written
        assert modes == [SHAPE_SNAPSHOT, SHAPE_SNAPSHOT, SHAPE_DELTA]
        assert '{"a": {"a":' in _contents(second)
    else:  # the same, but 350,000 replayed chars exceed MAX_REPLAY_GROWTH
        assert modes == [SHAPE_SNAPSHOT, SHAPE_SNAPSHOT, SHAPE_SNAPSHOT]


def test_a_lone_surrogate_in_an_accepted_reply_falls_back_to_a_snapshot():
    """Review 3 P1: a rewritten reply that cannot be sent as UTF-8 is never replayed."""
    body = json.dumps({
        "action": "continue", "summary": f"follow up {MARKER}",
        "intents": [_intent_dict("n1", task="probe SURROGATE once", max_steps=1)],
    }).replace("SURROGATE", "\\ud800")
    assert body.isascii()  # the reply itself is plain, sendable JSON text
    model = ReplayModel([_text(body), _decision(2, "two")], rounds=ROUNDS)
    events = Events()
    _drive(model, _suspended(2), events)
    second = model.calls[1]
    assert [s["mode"] for s in events.shapes()] == [SHAPE_SNAPSHOT, SHAPE_SNAPSHOT]
    assert [m.role for m in second.messages] == ["system", "user"]
    for message in second.messages:
        message.content.encode("utf-8")  # every message of the request is sendable
