"""Iter53: `context_mode="pi_compaction"`, Pi's chronological stacking and LLM compaction.

Contract owners: `planner/pi_compaction.py` (the port of `badlogic/pi-mono`
`packages/coding-agent/src/core/compaction/compaction.ts` and `utils.ts`, and the planner
conversation `PiTranscriptState`), its use in `Planner.decide` (`planner/planning.py`), the
`pi_transcript` checkpoint participant (`engine/checkpoint.py`, `engine/runtime.py`) and the
configuration surfaces (`types.py`, `experiment_validation.py`, `ui_job_config.py`).

What a failure means for an operator: the A/B baseline no longer is Pi's strategy (a wrong
token estimate or cut point, a prompt that differs from Pi's, a partial or tool-calling summary
kept as the run's memory), the planner reads a conversation that does not add up to what the
host recorded, a resumed run loses or corrupts its conversation, or a legacy or intent_lineage
run changes at all.

Expected values: token counts, cut points and serialized text are computed by hand from Pi's
algorithm (`ceil(chars / 4)` over UTF-16 code units). The prompts are compared with the text
of the reference TypeScript, copied here independently of the module. Planner requests are
compared with the messages an uncompacted run of the same script sent (a probe run), so the
expected bytes come from the host's own first-round build, not from the code under test.
Scripted models only: no provider is contacted, and nothing here shows how a real model
summarizes (AGENTS.md).
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_engine import _decision_json, _intent_dict, _text
from test_time_budgets import FakeWorker

from base_harness import private_files
from base_harness.engine import ExplorationEngine, checkpoint
from base_harness.errors import ModelError, PlannerError
from base_harness.planner import Planner, iterative
from base_harness.planner import pi_compaction as pc
from base_harness.planner.pi_compaction import (
    SUMMARIZATION_PROMPT,
    SUMMARIZATION_SYSTEM_PROMPT,
    TURN_PREFIX_SUMMARIZATION_PROMPT,
    UPDATE_SUMMARIZATION_PROMPT,
    CompactionSummaryMessage,
    PiCompactionError,
    PiCompactionSettings,
    PiTranscriptState,
    calculate_context_tokens,
    estimate_context_tokens,
    estimate_tokens,
    find_cut_point,
    prepare_compaction,
    run_compaction,
    serialize_conversation,
    should_compact,
)
from base_harness.run_checkpoint import STORE_NAME, CloseReason
from base_harness.tools import ToolRegistry
from base_harness.types import (
    CONTEXT_MODES,
    ExplorationState,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PiCompactionConfig,
    RunConstraints,
    ToolCall,
    to_jsonable,
)

PI = "pi_compaction"
FINAL = _text('{"summary":"done","objective_outcome":"incomplete"}')


@pytest.fixture(autouse=True)
def no_backoff(monkeypatch) -> None:
    monkeypatch.setattr(iterative, "_in_round_retry_sleep", lambda _delay: None)


def go(n: int) -> ModelResponse:
    return _decision_json("continue", f"round {n}", [_intent_dict(f"i{n}", max_steps=1)])


def summary_reply(text: str = "## Goal\nsummary", **kwargs: Any) -> ModelResponse:
    return ModelResponse(
        Message("assistant", text, **kwargs), kwargs.pop("finish", FinishReason.STOP)
    )


class PiModel:
    """A scripted planner model: decision requests and summary requests are answered from
    separate scripts, and every request is recorded."""

    def __init__(self, decisions, summaries=(), *, replays: bool = False) -> None:
        self.decisions = list(decisions)
        self.summaries = list(summaries)
        self.calls: list[list[Message]] = []
        self.summary_calls: list[tuple[list[Message], list[Any]]] = []
        if replays:
            self.replays_transcript = True

    def complete(self, messages, tools, **_kwargs):
        if messages and messages[0].content == SUMMARIZATION_SYSTEM_PROMPT:
            self.summary_calls.append((list(messages), list(tools)))
            reply = self.summaries.pop(0)
        else:
            self.calls.append(list(messages))
            reply = self.decisions.pop(0) if self.decisions else FINAL
            if callable(reply):
                reply = reply(messages)  # computed when its request arrives
        if isinstance(reply, Exception):
            raise reply
        return reply


def constraints(**kwargs: Any) -> RunConstraints:
    base = dict(
        context_mode=PI, max_rounds=4, max_total_steps=200, max_total_tool_calls=200,
        min_intent_steps=1, min_intent_tool_calls=0, max_no_progress_rounds=5,
    )
    return RunConstraints(**{**base, **kwargs})


def spec(config: PiCompactionConfig | None = None, **kwargs: Any) -> ObjectiveSpec:
    return ObjectiveSpec("Assess the catalog.", constraints=constraints(**kwargs),
                         pi_compaction=config)


def run_engine(model: PiModel, objective: ObjectiveSpec, **kwargs: Any):
    events: list[Any] = []
    planner = Planner(model, ToolRegistry())
    engine = ExplorationEngine(planner, FakeWorker())
    result = engine.run(objective, run_id="run", on_event=events.append, **kwargs)
    return planner, result, events


def guard(events, kind: str = pc.EVENT_KIND) -> list[dict[str, Any]]:
    return [dict(e.data) for e in events if e.data.get("kind") == kind]


def u(text: str) -> Message:
    return Message("user", text)


def a(text: str, *calls: ToolCall) -> Message:
    return Message("assistant", text, tool_calls=calls)


def tool(text: str) -> Message:
    return Message("tool", text, tool_call_id="c", name="t")


# ============================================================================ token estimation


def test_estimate_tokens_is_ceil_of_utf16_chars_over_four() -> None:
    assert estimate_tokens(u("abcd")) == 1
    assert estimate_tokens(u("abcde")) == 2
    assert estimate_tokens(Message("system", "x" * 9)) == 3
    assert estimate_tokens(tool("y" * 8)) == 2
    assert estimate_tokens(CompactionSummaryMessage("z" * 12)) == 3
    assert estimate_tokens(u("")) == 0
    # One emoji is two UTF-16 code units, as JavaScript's String.length counts it.
    assert estimate_tokens(u("\U0001F600" * 2)) == 1
    assert estimate_tokens(u("\U0001F600" * 3)) == 2
    # Assistant: text + name + JSON.stringify(arguments) (no whitespace).
    call = ToolCall("c1", "read", {"path": "a b"})
    assert estimate_tokens(a("ok", call)) == -(-(2 + 4 + len('{"path":"a b"}')) // 4)
    unparsed = ToolCall("c2", "go", None, raw_arguments="{bad")
    assert estimate_tokens(a("", unparsed)) == 2  # "go" + "{bad" = 6 chars


def test_calculate_context_tokens_prefers_total_tokens() -> None:
    assert calculate_context_tokens({"total_tokens": 900, "prompt_tokens": 1}) == 900
    assert calculate_context_tokens({"prompt_tokens": 700, "completion_tokens": 50}) == 750
    assert calculate_context_tokens({}) == 0
    assert calculate_context_tokens({"total_tokens": True, "prompt_tokens": 3}) == 3


def test_estimate_context_tokens_uses_the_last_valid_usage_plus_trailing_estimates() -> None:
    messages = [Message("system", "s" * 40), u("q" * 40), a("r" * 40), u("t" * 41)]
    full = estimate_context_tokens(messages)
    assert (full.tokens, full.usage_tokens, full.trailing_tokens, full.last_usage_index) == (
        41, 0, 41, None)
    used = estimate_context_tokens(messages, 1000, 2)
    assert (used.tokens, used.usage_tokens, used.trailing_tokens, used.last_usage_index) == (
        1011, 1000, 11, 2)
    # A usage that does not belong to an assistant message, is zero or out of range is not used.
    for tokens, index in ((1000, 1), (0, 2), (1000, 9), (None, 2), (1000, None)):
        assert estimate_context_tokens(messages, tokens, index) == full


def test_compaction_invalidates_usage_measured_before_it() -> None:
    state = PiTranscriptState(
        entries=[pc.TranscriptEntry("user", "x" * 400, 1),
                 pc.TranscriptEntry("assistant", "y" * 40, 1),
                 pc.TranscriptEntry("user", "z" * 40, 2),
                 pc.TranscriptEntry("assistant", "w" * 40, 2)],
        last_usage_tokens=5000, last_usage_entry=3,
    )
    assert state.projected_usage_index() == 4  # [system, u, a, u, a]
    state.apply_compaction(pc.PiCompactionResult("S", 2, 5000, 30))
    assert (state.last_usage_tokens, state.projected_usage_index()) == (None, None)
    assert state.first_kept_round_index == 2 and state.compaction_count == 1
    projected = state.project("sys")
    estimate = estimate_context_tokens(projected, state.last_usage_tokens,
                                       state.projected_usage_index())
    assert estimate.last_usage_index is None
    assert estimate.tokens == sum(estimate_tokens(m) for m in projected)


@pytest.mark.parametrize(("tokens", "expected"), [(89, False), (90, False), (91, True)])
def test_should_compact_boundary(tokens: int, expected: bool) -> None:
    settings = PiCompactionSettings(reserve_tokens=10, keep_recent_tokens=5)
    assert should_compact(tokens, 100, settings) is expected
    assert should_compact(10_000, 100, replace(settings, enabled=False)) is False


# ============================================================================ cut point


def test_find_cut_point_keeps_recent_tokens_and_cuts_at_a_user_turn() -> None:
    msgs = [u("a" * 400), a("b" * 400), u("c" * 400), a("d" * 400)]  # 100 tokens each
    assert find_cut_point(msgs, 0, 4, 150) == pc.CutPointResult(2, -1, False)
    assert find_cut_point(msgs, 0, 4, 100) == pc.CutPointResult(3, 2, True)  # split turn
    # Never more than the whole range: a tiny history is kept from its first message.
    assert find_cut_point(msgs, 0, 4, 10_000) == pc.CutPointResult(0, -1, False)
    assert find_cut_point([], 0, 0, 10) == pc.CutPointResult(0, -1, False)


def test_find_cut_point_never_cuts_at_a_tool_result_and_keeps_the_call() -> None:
    call = ToolCall("c", "read", {"path": "x"})
    msgs = [u("q" * 40), a("", call), tool("r" * 4000), tool("s" * 4000)]
    cut = find_cut_point(msgs, 0, 4, 500)
    # The trailing results exceed the budget alone: the assistant call before them is kept.
    assert cut == pc.CutPointResult(1, 0, True)
    assert all(msgs[i].role != "tool" for i in (cut.first_kept_index,))
    # Only tool results in range: nothing is a valid cut point.
    assert find_cut_point(msgs, 2, 4, 1) == pc.CutPointResult(2, -1, False)


# ============================================================================ serialization


def test_serialize_conversation_matches_pi_format_and_truncates_tool_results() -> None:
    call = ToolCall("c", "http_request", {"url": "http://t/", "n": 2})
    text = serialize_conversation([
        Message("system", "never shown"), u("hello"), u(""), a("thinking", call),
        a("", ToolCall("d", "x", {})), tool("r" * 2005), tool(""),
        CompactionSummaryMessage("old"),
    ])
    assert text == "\n\n".join([
        "[User]: hello",
        "[Assistant]: thinking",
        '[Assistant tool calls]: http_request(url="http://t/", n=2)',
        "[Assistant tool calls]: x()",
        "[Tool result]: " + "r" * 2000 + "\n\n[... 5 more characters truncated]",
        "[User]: " + pc.summary_message_text("old"),
    ])
    assert serialize_conversation([tool("abc")], tool_result_max_chars=2) == (
        "[Tool result]: ab\n\n[... 1 more characters truncated]")


# ============================================================================ prompts


def test_prompts_are_pi_text() -> None:
    assert SUMMARIZATION_SYSTEM_PROMPT == (
        "You are a context summarization assistant. Your task is to read a conversation "
        "between a user and an AI assistant, then produce a structured summary following the "
        "exact format specified.\n\nDo NOT continue the conversation. Do NOT respond to any "
        "questions in the conversation. ONLY output the structured summary."
    )
    assert SUMMARIZATION_PROMPT.startswith(
        "The messages above are a conversation to summarize. Create a structured context "
        "checkpoint summary that another LLM will use to continue the work.\n\nUse this EXACT "
        "format:\n\n## Goal\n")
    assert SUMMARIZATION_PROMPT.endswith(
        "Keep each section concise. Preserve exact file paths, function names, and error "
        "messages.")
    assert UPDATE_SUMMARIZATION_PROMPT.startswith(
        "The messages above are NEW conversation messages to incorporate into the existing "
        "summary provided in <previous-summary> tags.\n\nUpdate the existing structured summary "
        "with new information. RULES:\n- PRESERVE all existing information from the previous "
        "summary\n")
    assert TURN_PREFIX_SUMMARIZATION_PROMPT.endswith(
        "Only summarize information explicitly present above. Do not infer or recreate later "
        "messages.")
    for section in ("## Goal", "## Constraints & Preferences", "## Progress", "### Done",
                    "### In Progress", "### Blocked", "## Key Decisions", "## Next Steps",
                    "## Critical Context"):
        assert section in SUMMARIZATION_PROMPT and section in UPDATE_SUMMARIZATION_PROMPT


# ============================================================================ prepare and run


SETTINGS = PiCompactionSettings(reserve_tokens=10, keep_recent_tokens=150)
HISTORY = [u("a" * 400), a("b" * 400), u("c" * 400), a("d" * 400)]


def test_prepare_compaction_splits_history_and_kept_messages() -> None:
    prep = prepare_compaction(HISTORY, SETTINGS, fixed_tokens=7)
    assert prep is not None
    assert (prep.first_kept_index, prep.is_split_turn) == (2, False)
    assert prep.messages_to_summarize == tuple(HISTORY[:2])
    assert prep.turn_prefix_messages == ()
    assert prep.kept_messages == tuple(HISTORY[2:])
    assert prep.tokens_before == 7 + 400
    # Nothing to summarize: everything is kept, or the list ends on a summary.
    assert prepare_compaction(HISTORY, replace(SETTINGS, keep_recent_tokens=10_000)) is None
    assert prepare_compaction([], SETTINGS) is None
    assert prepare_compaction([*HISTORY, CompactionSummaryMessage("s")], SETTINGS) is None


def test_run_compaction_sends_the_initial_prompt_without_tools() -> None:
    model = PiModel([], [summary_reply("## Goal\nnew")])
    prep = prepare_compaction(HISTORY, SETTINGS, fixed_tokens=7)
    result = run_compaction(prep, model)
    ((messages, tools),) = model.summary_calls
    assert tools == []
    assert [m.role for m in messages] == ["system", "user"]
    assert messages[0].content == SUMMARIZATION_SYSTEM_PROMPT
    conversation = serialize_conversation(HISTORY[:2])
    assert messages[1].content == (
        f"<conversation>\n{conversation}\n</conversation>\n\n{SUMMARIZATION_PROMPT}")
    assert result.summary == "## Goal\nnew"
    assert (result.first_kept_index, result.tokens_before, result.is_split_turn) == (2, 407, False)
    assert result.estimated_tokens_after == (
        7 + estimate_tokens(u(pc.summary_message_text("## Goal\nnew"))) + 200)


def test_run_compaction_updates_a_previous_summary() -> None:
    model = PiModel([], [summary_reply("merged")])
    prep = prepare_compaction(HISTORY, SETTINGS, previous_summary="OLD")
    run_compaction(prep, model)
    ((messages, _tools),) = model.summary_calls
    text = messages[1].content
    assert text.startswith("<conversation>\n")
    assert "\n</conversation>\n\n<previous-summary>\nOLD\n</previous-summary>\n\n" in text
    assert text.endswith(UPDATE_SUMMARIZATION_PROMPT)


def test_run_compaction_of_a_split_turn_merges_history_and_turn_prefix() -> None:
    model = PiModel([], [summary_reply("H"), summary_reply("P")])
    prep = prepare_compaction(HISTORY, replace(SETTINGS, keep_recent_tokens=100))
    assert prep is not None and prep.is_split_turn
    assert prep.messages_to_summarize == tuple(HISTORY[:2])
    assert prep.turn_prefix_messages == (HISTORY[2],)
    result = run_compaction(prep, model)
    history, prefix = model.summary_calls
    assert history[0][1].content.endswith(SUMMARIZATION_PROMPT)
    assert prefix[0][1].content == (
        f"# Conversation\n{serialize_conversation([HISTORY[2]])}\n\n"
        f"# Instructions\n{TURN_PREFIX_SUMMARIZATION_PROMPT}")
    assert result.summary == "H\n\n---\n\n**Turn Context (split turn):**\n\nP"
    assert result.first_kept_index == 3 and result.is_split_turn


def test_a_split_turn_with_no_earlier_history_keeps_the_previous_summary() -> None:
    model = PiModel([], [summary_reply("P")])
    msgs = [u("c" * 400), a("d" * 400)]
    prep = prepare_compaction(msgs, replace(SETTINGS, keep_recent_tokens=100),
                              previous_summary="OLD")
    assert prep is not None and prep.messages_to_summarize == () and prep.is_split_turn
    result = run_compaction(prep, model)
    assert len(model.summary_calls) == 1
    assert result.summary == "OLD\n\n---\n\n**Turn Context (split turn):**\n\nP"


@pytest.mark.parametrize("reply", [
    ModelResponse(Message("assistant", "partial"), FinishReason.LENGTH),
    ModelResponse(Message("assistant", "x"), FinishReason.OTHER),
    ModelResponse(Message("assistant", "x"), FinishReason.REFUSAL),
    ModelResponse(Message("assistant", "", tool_calls=(ToolCall("c", "read", {}),)),
                  FinishReason.TOOL_CALLS),
    ModelResponse(Message("assistant", "text", tool_calls=(ToolCall("c", "read", {}),)),
                  FinishReason.STOP),
    ModelResponse(Message("assistant", "   "), FinishReason.STOP),
    ModelError("provider down", retryable=True),
], ids=["length", "error", "refusal", "tool_call", "tool_call_on_stop", "empty", "model_error"])
def test_a_failed_summary_is_rejected_and_never_kept(reply) -> None:
    model = PiModel([], [reply])
    prep = prepare_compaction(HISTORY, SETTINGS)
    with pytest.raises(PiCompactionError):
        run_compaction(prep, model)
    # The same request answered normally is accepted (paired allow case).
    assert run_compaction(prep, PiModel([], [summary_reply("ok")])).summary == "ok"


def test_state_round_trips_through_json_and_refuses_malformed_data() -> None:
    state = PiTranscriptState(
        entries=[pc.TranscriptEntry("user", "{}", 1), pc.TranscriptEntry("assistant", "{}", 1)],
        summary="S", compaction_count=2, compacted_message_count=6,
        item_hashes={"findings": {"ab"}}, value_hashes={"scope": "cd"},
        last_usage_tokens=99, last_usage_entry=1,
        host_notes=[{"round_index": 1, "recorded_action": "abort"}],
    )
    draft = pc.RoundDraft(2, "{}", {"k": ["h"]}, {"v": "h"}, ["gone"], 1)
    state.accept(draft, '{"action":"continue","intents":[{"id":"x"}]}', usage_tokens=5)
    data = json.loads(json.dumps(state.to_dict()))
    restored = PiTranscriptState.from_dict(data)
    assert restored.to_dict() == state.to_dict()
    assert data["first_kept_round_index"] == 1
    for broken in (
        {**data, "version": 2},
        {**data, "entries": [{"role": "system", "content": "", "round_index": 1}]},
        {**data, "last_usage_entry": 0},  # a user entry carries no usage
        {**data, "compaction_count": -1},
        {k: v for k, v in data.items() if k != "pending"},
    ):
        with pytest.raises(ValueError):
            PiTranscriptState.from_dict(broken)


# ============================================================================ planner, end to end


def _probe(rounds: int = 4) -> list[list[Message]]:
    """The requests of an uncompacted run of the same script (the expected bytes)."""
    model = PiModel([go(n) for n in range(1, rounds + 1)])
    run_engine(model, spec(PiCompactionConfig(context_window=10_000_000), max_rounds=rounds))
    return model.calls[:rounds]


def test_rounds_stack_chronologically_with_verbatim_decisions_and_new_results() -> None:
    model = PiModel([go(1), go(2), go(3), _decision_json("complete", "done")])
    planner, result, events = run_engine(model, spec(max_rounds=4))
    first, second, third, fourth = model.calls[:4]
    assert [m.role for m in first] == ["system", "user"]
    # Each request is the previous one, the model's own decision text and one new user message.
    for before, after, reply in ((first, second, go(1)), (second, third, go(2)),
                                 (third, fourth, go(3))):
        assert after[:-1] == [*before, Message("assistant", reply.message.content)]
        assert after[-1].role == "user"
    assert json.loads(first[1].content)["round_index"] == 1
    update = json.loads(third[-1].content)
    assert update["round_index"] == 3 and update["previous_round_index"] == 2
    assert "remaining_budgets" in update and "how_to_read" in update
    # Only round 2's results are new in round 3: the summary of i2, not again i1.
    summaries = update["round_results"]["prior_summaries"]
    assert [item["intent_id"] for item in summaries] == ["i2"]
    assert "prior_decisions" not in update["round_results"]
    assert not guard(events)
    assert result.state.round_index >= 4
    state = planner.pi_transcripts.state("run")
    assert state is not None and state.compaction_count == 0
    assert guard(events, "planner_round_shape") == []  # not a replay client


def test_compaction_triggers_over_the_threshold_and_planning_continues() -> None:
    probe = _probe()
    tokens = [sum(estimate_tokens(m) for m in call) for call in probe]
    # Keep the threshold at round two while allowing the compacted request to fit.
    window = tokens[2]
    reserve = window - tokens[1]
    assert tokens[2] > window - reserve >= tokens[1]
    keep = estimate_tokens(probe[2][3]) + estimate_tokens(probe[2][4])  # u2 + a2
    model = PiModel([go(1), go(2), go(3), go(4)],
                    [summary_reply("## Goal\nS1"), summary_reply("## Goal\nS2")])
    planner, _result, events = run_engine(model, spec(
        PiCompactionConfig(reserve_tokens=reserve, keep_recent_tokens=keep,
                           context_window=window), max_rounds=4))

    (request, tools), (update_request, update_tools) = model.summary_calls
    assert tools == update_tools == []
    conversation = serialize_conversation([probe[1][1], probe[1][2]])  # u1, a1
    assert request[1].content == (
        f"<conversation>\n{conversation}\n</conversation>\n\n{SUMMARIZATION_PROMPT}")
    first, second, third, fourth = model.calls[:4]
    assert (first, second) == (probe[0], probe[1])
    summary = Message("user", pc.summary_message_text("## Goal\nS1"))
    assert third == [probe[2][0], summary, *probe[2][3:]]
    # Planning continued on the compacted conversation; round 4 compacted again with Pi's
    # iterative update of the previous summary (u2, a2 folded into it).
    folded = serialize_conversation(third[2:4])
    assert update_request[1].content == (
        f"<conversation>\n{folded}\n</conversation>\n\n"
        "<previous-summary>\n## Goal\nS1\n</previous-summary>\n\n"
        f"{UPDATE_SUMMARIZATION_PROMPT}")
    assert fourth[:-1] == [
        probe[3][0], Message("user", pc.summary_message_text("## Goal\nS2")),
        third[4], Message("assistant", go(3).message.content),
    ]
    # The summary request of round 3 was a planner step: only the remaining budget differs.
    expected, sent = json.loads(probe[3][-1].content), json.loads(fourth[-1].content)
    assert sent["remaining_budgets"] != expected["remaining_budgets"]
    assert {k: v for k, v in sent.items() if k != "remaining_budgets"} == {
        k: v for k, v in expected.items() if k != "remaining_budgets"}
    compacted, again = guard(events)
    assert compacted["status"] == again["status"] == pc.STATUS_COMPACTED
    assert compacted["tokens_before"] == tokens[2]
    assert compacted["estimated_tokens_after"] == sum(estimate_tokens(m) for m in third)
    assert compacted["estimated_tokens_after"] <= window
    assert (compacted["first_kept_round"], compacted["compaction_count"]) == (2, 1)
    assert compacted["context_window"] == window and compacted["is_split_turn"] is False
    assert (again["first_kept_round"], again["compaction_count"]) == (3, 2)
    assert again["estimated_tokens_after"] == sum(estimate_tokens(m) for m in fourth)
    assert again["estimated_tokens_after"] <= window
    state = planner.pi_transcripts.state("run")
    assert state.summary == "## Goal\nS2" and state.first_kept_round_index == 3
    assert state.compacted_message_count == 4


def test_a_failed_compaction_that_still_fits_continues_uncompacted() -> None:
    probe = _probe(3)
    tokens = [sum(estimate_tokens(m) for m in call) for call in probe]
    window = tokens[2] + 10  # over the threshold, under the window
    reserve = window - tokens[1]
    keep = estimate_tokens(probe[2][3]) + estimate_tokens(probe[2][4])
    cut = ModelResponse(Message("assistant", "partial"), FinishReason.LENGTH)
    model = PiModel([go(1), go(2), go(3)], [cut])
    planner, _result, events = run_engine(model, spec(
        PiCompactionConfig(reserve_tokens=reserve, keep_recent_tokens=keep,
                           context_window=window), max_rounds=3))
    assert model.calls[2] == probe[2]  # sent as it was, nothing replaced by a partial summary
    (event,) = guard(events)
    assert event["status"] == pc.STATUS_FAILED and "token cap" in event["error"]
    state = planner.pi_transcripts.state("run")
    assert state.summary is None and state.compaction_count == 0


def test_a_failed_compaction_over_the_window_is_a_clean_planner_error() -> None:
    probe = _probe(3)
    tokens = [sum(estimate_tokens(m) for m in call) for call in probe]
    window = tokens[1] + 1
    keep = estimate_tokens(probe[2][3]) + estimate_tokens(probe[2][4])
    model = PiModel([go(1), go(2), go(3)], [ModelError("summary provider down")])
    planner = Planner(model, ToolRegistry())
    objective = spec(PiCompactionConfig(reserve_tokens=1, keep_recent_tokens=keep,
                                        context_window=window), max_rounds=3)
    state = ExplorationState(run_id="r")
    for n in (1, 2):
        decision = planner.decide(objective, state)
        state = replace(state, round_index=n, decisions=(*state.decisions, decision))
        state = replace(state, summaries=probe_summaries(n, state))
    with pytest.raises(PlannerError, match="pi compaction failed"):
        planner.decide(objective, state)
    assert len(model.calls) == 2  # the decision request of round 3 was never sent


def probe_summaries(n: int, state: ExplorationState):
    worker = FakeWorker()
    intent = state.decisions[-1].intents[0]
    artifact = worker.execute_intent(intent, run_id="r", round_index=n)
    return (*state.summaries, artifact.summary)


def test_a_decision_the_engine_did_not_record_is_dropped_with_its_round() -> None:
    model = PiModel([go(1), go(1), go(1), go(2)])
    planner = Planner(model, ToolRegistry())
    objective = spec(max_rounds=3)
    state = ExplorationState(run_id="r")
    planner.decide(objective, state)  # round 1 decided but never recorded
    planner.decide(objective, state)  # the engine asks round 1 again
    first, again = model.calls[:2]
    assert again == first  # no unrecorded decision is carried
    recorded = planner.decide(objective, state)
    state = replace(state, round_index=1, decisions=(recorded,))
    planner.decide(objective, state)
    assert [m.role for m in model.calls[3]] == ["system", "user", "assistant", "user"]


def test_an_adjusted_decision_is_reported_to_the_model() -> None:
    model = PiModel([go(1), go(2)])
    planner = Planner(model, ToolRegistry())
    objective = spec(max_rounds=3)
    state = ExplorationState(run_id="r")
    decision = planner.decide(objective, state)
    recorded = replace(decision, intents=())  # the engine dropped the intent
    state = replace(state, round_index=1, decisions=(recorded,))
    planner.decide(objective, state)
    update = json.loads(model.calls[1][-1].content)
    assert update["host_adjusted_decisions"] == [{
        "round_index": 1, "returned_action": "continue", "returned_intent_ids": ["i1"],
        "recorded_action": "continue", "recorded_intent_ids": [],
    }]


def test_a_replay_client_gets_the_same_stacked_conversation_and_snapshot_shapes() -> None:
    model = PiModel([go(1), go(2)], replays=True)
    events: list[dict[str, Any]] = []
    sink = SimpleNamespace(emit=lambda _event, **data: events.append(data))
    planner = Planner(model, ToolRegistry())
    objective = spec(max_rounds=3)
    state = ExplorationState(run_id="r")
    decision = planner.decide(objective, state, event_sink=sink)
    state = replace(state, round_index=1, decisions=(decision,))
    planner.decide(objective, state, event_sink=sink)
    assert model.calls[1][:-1] == [*model.calls[0], Message("assistant", go(1).message.content)]
    assert not any("planner_state_update" in m.content for m in model.calls[1])


def test_rule_d_withholds_a_sent_text_from_every_later_request(monkeypatch) -> None:
    from base_harness.planner import planning

    needles: list[frozenset[str]] = [frozenset()]
    monkeypatch.setattr(
        planning, "pi_withholding", lambda _state: pc.Withholding(needles=needles[0])
    )
    secret_reply = _decision_json("continue", "look at SECRETROUTE", [_intent_dict("i1")])
    model = PiModel([secret_reply, go(2)])
    planner = Planner(model, ToolRegistry())
    objective = spec(max_rounds=3)
    state = ExplorationState(run_id="r")
    decision = planner.decide(objective, state)
    state = replace(state, round_index=1, decisions=(decision,))
    needles[0] = frozenset({"SECRETROUTE"})
    planner.decide(objective, state)
    sent = model.calls[1]
    assert not any("SECRETROUTE" in m.content for m in sent)
    assert json.loads(sent[2].content)["summary"] == "[withheld]"
    # The stored conversation keeps the model's text; only what is sent is withheld.
    assert "SECRETROUTE" in planner.pi_transcripts.state("r").entries[1].content


# ============================================================================ checkpoint


@pytest.mark.skipif(not private_files.platform_supported(), reason="private store")
@pytest.mark.parametrize("transcript", ["valid", "missing", "invalid", "adjusted", "mismatch"])
def test_checkpoint_saves_and_a_resume_restores_the_conversation(
    tmp_path: Path, transcript: str,
) -> None:
    from test_enh06_checkpoint_contract import _writer

    from base_harness.run_checkpoint import CheckpointSupport
    from base_harness.tools.secret_index import CoverageGap
    from base_harness.tools.transactions import TransactionStore

    writer, pinned, _ = _writer(tmp_path)
    path = tmp_path / "run" / "private" / STORE_NAME
    backup = tmp_path / "round-two.sqlite3"

    def snapshot_then(reply):
        def answer(_messages):
            with closing(sqlite3.connect(path)) as src, closing(sqlite3.connect(backup)) as dst:
                src.backup(dst)
            return reply
        return answer

    objective = spec(max_rounds=4)
    second = go(2)
    if transcript == "adjusted":
        second = _decision_json("continue", "round 2", [
            _intent_dict("i2", max_steps=1), _intent_dict("removed", max_steps=1),
        ])

    class AdjustedPlanner(Planner):
        def decide(self, *args, **kwargs):
            decision = super().decide(*args, **kwargs)
            return replace(decision, intents=decision.intents[:1])

    model = PiModel([go(1), second, snapshot_then(go(3)), go(4)])
    planner_type = AdjustedPlanner if transcript == "adjusted" else Planner
    planner = planner_type(model, ToolRegistry())
    try:
        ExplorationEngine(planner, FakeWorker()).run(objective, run_id="run", checkpoint=writer)
        assert writer.reason is CloseReason.LOOP_EXIT
    finally:
        writer.shutdown()
        pinned.close()
    live_third = model.calls[2]

    with closing(sqlite3.connect(backup)) as db:
        _meta, generations, states = checkpoint.read_store(db, "run")
    assert generations[-1].round_index == 2
    assert checkpoint.PI_TRANSCRIPT in states
    data = checkpoint.pi_transcript_data(states[checkpoint.PI_TRANSCRIPT])
    restored = PiTranscriptState.from_dict(data)
    assert [e.round_index for e in restored.entries] == [1, 1]  # round 1 committed
    assert restored.pending is not None and restored.pending.draft.round_index == 2

    if transcript == "missing":
        del states[checkpoint.PI_TRANSCRIPT]
    elif transcript == "invalid":
        states[checkpoint.PI_TRANSCRIPT].collections["state"] = []
    elif transcript == "mismatch":
        decisions = states[checkpoint.ACCUMULATOR].collections["decisions"]
        # The last decision has the same round, action, summary and intent IDs.
        decisions[-1] = replace(decisions[-1], planner_steps=100)
    plan = checkpoint.ResumePlan("run", 2, 3, states)
    resumed_model = PiModel([go(3), go(4)])
    resumed_planner = Planner(resumed_model, ToolRegistry())
    # An unrelated run may already occupy this ID and have the same round numbers.
    stale = PiTranscriptState(entries=[
        pc.TranscriptEntry("user", '{"old":"PRIVATE-PRIOR-RUN"}', 1),
        pc.TranscriptEntry("assistant", "{}", 1),
    ])
    resumed_planner.pi_transcript_restore("run", stale.to_dict())
    store = TransactionStore()
    store.register_run_secrets("run")
    engine = ExplorationEngine(resumed_planner, FakeWorker())
    engine.checkpoint_support = CheckpointSupport(
        store, "run",
        mark_resumed=lambda: store.mark_run_secret_coverage_incomplete("run", CoverageGap.RESUMED),
    )
    engine.run(objective, run_id="run", resume=plan)
    if transcript in ("valid", "adjusted"):
        assert resumed_model.calls[0] == live_third
        if transcript == "adjusted":
            (note,) = json.loads(live_third[-1].content)["host_adjusted_decisions"]
            assert note["returned_intent_ids"] == ["i2", "removed"]
            assert note["recorded_intent_ids"] == ["i2"]
            assert "host_adjusted_decisions" not in json.loads(resumed_model.calls[1][-1].content)
    else:
        assert len(resumed_model.calls[0]) == 2
        assert all("PRIVATE-PRIOR-RUN" not in m.content for m in resumed_model.calls[0])


def test_a_store_without_the_participant_still_restores_and_legacy_compat_is_unchanged() -> None:
    legacy = checkpoint.compat_document(
        context_mode="legacy", assurance_policy=None, harness_version="h", evaluator_version="e")
    assert json.loads(legacy)["participants"] == dict(checkpoint.PARTICIPANT_VERSIONS)
    lineage = checkpoint.compat_document(
        context_mode="intent_lineage", assurance_policy=None, harness_version="h",
        evaluator_version="e")
    assert json.loads(lineage)["participants"] == dict(checkpoint.PARTICIPANT_VERSIONS)
    pi = checkpoint.compat_document(
        context_mode=PI, assurance_policy=None, harness_version="h", evaluator_version="e")
    assert json.loads(pi)["participants"] == {
        **checkpoint.PARTICIPANT_VERSIONS, checkpoint.PI_TRANSCRIPT: 1}
    state = PiTranscriptState(entries=[pc.TranscriptEntry("user", "x", 1)])
    exported = checkpoint.export_pi_transcript(state.to_dict())
    stored = checkpoint.RestoredParticipant(
        exported.version, exported.scalars,
        {k: list(v) for k, v in exported.collections.items()})
    assert PiTranscriptState.from_dict(checkpoint.pi_transcript_data(stored)).to_dict() == (
        state.to_dict())


# ============================================================================ configuration


def test_context_mode_enum_and_spec_settings() -> None:
    assert CONTEXT_MODES == (
        "legacy",
        "intent_lineage",
        PI,
        "norma_compaction",
        "strix_compaction",
    )
    assert RunConstraints(context_mode=PI).context_mode == PI
    assert to_jsonable(RunConstraints(context_mode=PI))["context_mode"] == PI
    plain = ObjectiveSpec("o")
    assert "pi_compaction" not in to_jsonable(plain)
    opted = ObjectiveSpec("o", pi_compaction=PiCompactionConfig(keep_recent_tokens=500))
    assert to_jsonable(opted)["pi_compaction"] == {"keep_recent_tokens": 500}
    assert checkpoint.spec_shape_digest(plain) != checkpoint.spec_shape_digest(opted)
    assert checkpoint.spec_shape_digest(plain) == checkpoint.spec_shape_digest(ObjectiveSpec("o"))
    defaults = PiCompactionSettings.from_config(None)
    assert (defaults.reserve_tokens, defaults.keep_recent_tokens) == (16384, 20000)
    assert pc.resolve_context_window(defaults, object()) == pc.FALLBACK_CONTEXT_WINDOW
    configured = SimpleNamespace(model_config=SimpleNamespace(context_window_tokens=200_000))
    assert pc.resolve_context_window(defaults, configured) == 200_000
    assert pc.resolve_context_window(replace(defaults, context_window=9), configured) == 9
    for bad in ({"reserve_tokens": 0}, {"keep_recent_tokens": True},
                {"context_window": 10, "reserve_tokens": 10}, {"context_window": "1"}):
        with pytest.raises(ValueError):
            PiCompactionConfig(**bad)


def test_experiment_accepts_and_round_trips_the_mode_and_settings(tmp_path: Path) -> None:
    from test_experiment import BASE, write

    from base_harness.run_plan import ExperimentError, load_experiment

    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    assert plain.pi_compaction is None and "pi_compaction" not in plain.to_dict()
    doc = {**BASE, "budgets": {**BASE.get("budgets", {}), "context_mode": PI},
           "pi_compaction": {"reserve_tokens": 2048, "context_window": 64000}}
    declared = load_experiment(write(tmp_path, doc, "pi.json"))
    assert declared.constraints.context_mode == PI
    assert declared.pi_compaction == PiCompactionConfig(reserve_tokens=2048, context_window=64000)
    assert declared.objective_options()["pi_compaction"] == declared.pi_compaction
    exported = declared.to_dict()
    assert exported["pi_compaction"] == {"reserve_tokens": 2048, "context_window": 64000}
    assert exported["budgets"]["context_mode"] == PI
    again = load_experiment(write(tmp_path, exported, "again.json"))
    assert again.objective_options() == declared.objective_options()
    empty = load_experiment(write(tmp_path, {**BASE, "pi_compaction": {}}, "empty.json"))
    assert empty.pi_compaction == PiCompactionConfig()
    cli = load_experiment(write(tmp_path, BASE, "cli.json"), context_mode=PI)
    assert cli.constraints.context_mode == PI
    for bad in ({"reserve_tokens": 0}, {"unknown": 1}, {"context_window": 100,
                                                       "reserve_tokens": 100}, [1]):
        with pytest.raises(ExperimentError, match=r"\$\.pi_compaction"):
            load_experiment(write(tmp_path, {**BASE, "pi_compaction": bad}, "bad.json"))


def test_ui_job_accepts_the_mode_and_keeps_the_file_only_settings(tmp_path: Path) -> None:
    from base_harness.run_plan import load_experiment
    from tests.test_ui_job_edit_guards import (
        _get,
        _output_fixture,
        _put,
        _server,
        _sheet_edit,
        _stored,
    )

    settings = {"keep_recent_tokens": 4000}
    path = _output_fixture(tmp_path, "j", None, pi_compaction=settings,
                           budgets={"max_rounds": 2, "context_mode": PI})
    with _server(tmp_path) as (_svc, srv):
        summary = _get(srv, "j")
        assert summary["budgets"]["context_mode"] == PI
        status, out = _put(srv, "j", _sheet_edit(tmp_path, summary, budgets={"max_rounds": 3}))
        assert status == 200, out
    stored = _stored(tmp_path, "j")
    assert stored["pi_compaction"] == settings
    assert stored["budgets"] == {"max_rounds": 3, "context_mode": PI}
    config = load_experiment(path)
    assert config.pi_compaction == PiCompactionConfig(keep_recent_tokens=4000)
    assert config.constraints.context_mode == PI


# ============================================================================ regression


def test_legacy_and_lineage_bytes_are_unchanged() -> None:
    from tests.support import iter52_parity as parity

    golden = Path(__file__).resolve().parent / "fixtures" / "iter52" / "default_parity_d3cc6b6.json"
    assert parity.parity_digests() == json.loads(golden.read_text())["digests"]


def test_a_legacy_run_keeps_two_messages_and_no_conversation() -> None:
    model = PiModel([go(1), go(2), _decision_json("complete", "done")])
    planner, _result, events = run_engine(model, spec(context_mode="legacy", max_rounds=3))
    assert all([m.role for m in call] == ["system", "user"] for call in model.calls[:3])
    assert planner.pi_transcript_export("run") is None
    assert model.summary_calls == [] and not guard(events)


@pytest.mark.parametrize("usage", [{"total_tokens": 99_000}, {}])
def test_provider_usage_of_the_last_decision_drives_the_next_estimate(usage) -> None:
    first = replace(go(1), usage=usage)
    model = PiModel([first, go(2)])
    events: list[dict[str, Any]] = []
    sink = SimpleNamespace(emit=lambda _event, **data: events.append(data))
    planner = Planner(model, ToolRegistry())
    objective = spec(PiCompactionConfig(reserve_tokens=1000, context_window=100_000))
    state = ExplorationState(run_id="r")
    decision = planner.decide(objective, state, event_sink=sink)
    state = replace(state, round_index=1, decisions=(decision,))
    planner.decide(objective, state, event_sink=sink)
    pi_events = [e for e in events if e.get("kind") == pc.EVENT_KIND]
    if not usage:
        assert pi_events == []  # the estimate alone stays far under the threshold
        return
    # 99,000 measured tokens through the decision plus the estimate of the new user message.
    (event,) = pi_events
    assert event["status"] == pc.STATUS_SKIPPED  # one turn only: nothing older to summarize
    assert event["tokens_before"] == 99_000 + estimate_tokens(model.calls[1][-1])
    assert model.summary_calls == [] and len(model.calls) == 2


# ============================================================================ review fixes (R1)


def _summary_of(intent, round_index: int, **changes: Any):
    artifact = FakeWorker().execute_intent(intent, run_id="r", round_index=round_index)
    return replace(artifact.summary, **changes)


def drive(planner: Planner, objective: ObjectiveSpec, rounds: int, *, sink: Any = None,
          state: ExplorationState | None = None) -> ExplorationState:
    """Decide `rounds` rounds as the engine would: record each decision and its worker."""
    state = state or ExplorationState(run_id="r")
    for _ in range(rounds):
        n = state.round_index + 1
        decision = planner.decide(objective, state, event_sink=sink)
        summaries = tuple(_summary_of(intent, n) for intent in decision.intents)
        state = replace(state, round_index=n, decisions=(*state.decisions, decision),
                        summaries=(*state.summaries, *summaries))
    return state


class Sink:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.usage: list[Any] = []
        self.steps = 0

    def emit(self, _event, **data) -> None:
        self.events.append(data)

    def _record_planner_usage(self, usage) -> None:
        self.usage.append(dict(usage))

    def _record_planner_cost(self, *, steps: int = 0, tool_calls: int = 0) -> None:
        self.steps += steps

    def pi(self) -> list[dict[str, Any]]:
        return [e for e in self.events if e.get("kind") == pc.EVENT_KIND]


def _drive_probe(rounds: int = 3) -> list[list[Message]]:
    model = PiModel([go(n) for n in range(1, rounds + 1)])
    drive(Planner(model, ToolRegistry()), spec(PiCompactionConfig(context_window=10_000_000)),
          rounds)
    return model.calls


def _tokens(call: list[Message]) -> int:
    return sum(estimate_tokens(m) for m in call)


# (1) withdrawn discovery IDs and their source metadata never replay, also after a restore.
def test_a_withdrawn_or_restored_discovery_never_replays_and_returns_when_released() -> None:
    from base_harness.types import Discovery, DiscoveryReleaseState

    record = Discovery("disc-7f3a", "url", "https://t.test/hidden-admin-path", "i1",
                       "w-i1", "call-source-91")
    open_release = DiscoveryReleaseState()
    model = PiModel([go(1), go(2)])
    planner = Planner(model, ToolRegistry())
    objective = spec(max_rounds=6)
    state = ExplorationState(run_id="r", discovery_release=open_release)
    decision = planner.decide(objective, state)
    state = replace(state, round_index=1, decisions=(decision,),
                    summaries=(_summary_of(decision.intents[0], 1, discoveries=(record,)),))
    second = planner.decide(objective, state)
    shown = model.calls[1][-1].content
    assert "disc-7f3a" in shown and "call-source-91" in shown  # paired: released is shown

    # A checkpoint restore withholds every restored discovery (release suspended).
    exported = planner.pi_transcript_export("r")
    resumed_model = PiModel([go(3), go(4)])
    resumed = Planner(resumed_model, ToolRegistry())
    resumed.pi_transcript_restore("r", json.loads(json.dumps(exported)))
    state = replace(state, round_index=2, decisions=(*state.decisions, second),
                    discovery_release=DiscoveryReleaseState(suspended=True))
    third = resumed.decide(objective, state)
    assert len(resumed_model.calls[0]) == 6  # both earlier turns were actually replayed
    sent = json.dumps([m.content for m in resumed_model.calls[0]])
    for text in ("disc-7f3a", "hidden-admin-path", "call-source-91"):
        assert text not in sent
    # Released again: the row is sent again, since the copy the conversation holds is withheld.
    state = replace(state, round_index=3, decisions=(*state.decisions, third),
                    discovery_release=open_release)
    resumed.decide(objective, state)
    update = json.loads(resumed_model.calls[1][-1].content)
    rows = update["round_results"]["discoveries"]
    assert [row["discovery_id"] for row in rows] == ["disc-7f3a"]


def test_a_discovery_row_is_withheld_whole_with_its_source_metadata() -> None:
    row = {"discovery_id": "disc-1", "kind": "url", "value": "v", "source_call_id": "c-77"}
    content = json.dumps({"discoveries": [row, {"discovery_id": "disc-2"}],
                          "unfollowed_discovery_ids": ["disc-1", "disc-2"]})
    out = json.loads(pc.scrub_text(content, pc.Withholding(ids=frozenset({"disc-1"}))))
    assert out == {"discoveries": ["[withheld]", {"discovery_id": "disc-2"}],
                   "unfollowed_discovery_ids": ["[withheld]", "disc-2"]}
    assert pc.scrub_text(content, pc.Withholding(ids=frozenset({"disc-9"}))) == content


@pytest.mark.parametrize("identifier", ["disc%2D1", r"disc\u002d1", ["disc-1"]])
def test_noncanonical_discovery_row_never_leaves_source_metadata(identifier) -> None:
    content = json.dumps({"discovery_id": identifier, "source_call_id": "private-source"})
    assert "private-source" not in pc.scrub_text(content, pc.Withholding(ids=frozenset({"disc-1"})))
    assert pc.scrub_text(content, pc.Withholding()) == content


def test_summary_cannot_replay_a_withdrawn_source_on_a_separate_line() -> None:
    from base_harness.types import Discovery, DiscoveryReleaseState

    record = Discovery("disc-1", "url", "private-value", "intent-17", "worker-23", "call-19")
    planner = Planner(PiModel([go(1)]), ToolRegistry())
    decision = planner.decide(spec(), ExplorationState(run_id="r"))
    summary = _summary_of(decision.intents[0], 1, discoveries=(record,))
    state = ExplorationState(run_id="r", summaries=(summary,),
                             discovery_release=DiscoveryReleaseState(suspended=True))
    text = "disc-1\nsource: call-19\nworker-23\nintent-17\nkeep"
    transcript = PiTranscriptState(summary=text)
    assert transcript.summary_text(pc.Withholding.from_state(state)) == (
        "[withheld]\n[withheld]\n[withheld]\n[withheld]\nkeep"
    )
    assert transcript.summary_text() == text


# (2) fenced or unicode-escaped records are withheld (fail closed).
def test_fenced_or_escaped_records_are_withheld() -> None:
    withholding = pc.Withholding(needles=frozenset({"SECRETROUTE"}))
    fenced = '```json\n{"action": "continue", "summary": "see \\u0053ECRETROUTE"}\n```'
    assert json.loads(pc.scrub_text(fenced, withholding)) == {
        "action": "continue", "summary": "[withheld]"}
    # Not one JSON value: a structured message is withheld whole while anything is withheld.
    prose = 'Decision: {"summary": "\\u0053ECRETROUTE"} and more'
    assert pc.scrub_text(prose, withholding) == "[withheld]"
    # Free text (a summary) is withheld line by line, escaped forms included.
    summary = "## Goal\nvisit \\u0053ECRETROUTE now\n- keep"
    assert pc.scrub_text(summary, withholding, structured=False) == (
        "## Goal\n[withheld]\n- keep")
    # Paired allow cases: nothing withheld, nothing changed.
    for text in (fenced, prose, summary):
        assert pc.scrub_text(text, pc.Withholding()) == text
    clean = '```json\n{"summary": "fine"}\n```'
    assert pc.scrub_text(clean, withholding) == clean
    escaped = r"bad \ud800, private \ud83d\ude00"
    assert pc.scrub_text(escaped, {"😀"}, structured=False) == "[withheld]"


@pytest.mark.parametrize("structured", [True, False])
def test_shadowed_json_property_is_not_replayed_verbatim(structured: bool) -> None:
    content = '```json\n' + r'{"note":"\u0050RIVATE","note":"ok"}' + '\n```'
    assert pc.scrub_text(content, {"PRIVATE"}, structured=structured) == "[withheld]"
    assert pc.scrub_text(content, set(), structured=structured) == content


# (3) a fresh run under a reused run ID gets no earlier history.
def test_a_fresh_run_reusing_a_run_id_starts_a_new_conversation() -> None:
    model = PiModel([go(1), go(2), go(1)])
    planner = Planner(model, ToolRegistry())
    objective = spec(max_rounds=4)
    drive(planner, objective, 2)
    assert len(model.calls[1]) == 4
    planner.decide(objective, ExplorationState(run_id="r"))  # a new run, same ID
    assert model.calls[2] == model.calls[0]
    # A conversation whose decisions the engine never recorded is not this run's either.
    stale = PiTranscriptState(entries=[pc.TranscriptEntry("user", "{}", 5),
                                       pc.TranscriptEntry("assistant", "{}", 5)])
    assert not pc._belongs(stale, (replace(go_decision(), round_index=1),))


def test_evicted_round_cannot_attach_late_reply_to_reused_id() -> None:
    transcripts = pc.PlannerPiTranscripts()

    def start(run_id):
        return transcripts.begin(
            run_id, decisions=(), payload={}, round_index=1, system_prompt="s",
            initial_content="{}", withholding=(), model=PiModel([]),
            settings=PiCompactionSettings(),
        )

    stale = start("r")
    for index in range(pc.MAX_RUNS):
        start(str(index))
    assert transcripts.export("r") is None
    current = start("r")
    current.accept("current", usage=None)
    stale.accept("private", usage=None)
    assert transcripts.export("r")["pending"]["assistant_content"] == "current"


def go_decision():
    from base_harness.types import PlannerAction, PlannerDecision

    return PlannerDecision(round_index=1, action=PlannerAction.CONTINUE, summary="s")


# (4) every summary attempt is a planner step with its usage; the step cap is enforced.
@pytest.mark.parametrize("reason", [FinishReason.LENGTH, FinishReason.REFUSAL, FinishReason.OTHER])
def test_summary_attempts_are_planner_steps_with_usage_even_when_rejected(reason) -> None:
    probe = _drive_probe()
    window = _tokens(probe[2]) + 10
    reserve = window - _tokens(probe[1])
    keep = estimate_tokens(probe[2][3]) + estimate_tokens(probe[2][4])
    rejected = ModelResponse(Message("assistant", "partial"), reason,
                             usage={"prompt_tokens": 900, "completion_tokens": 64})
    model = PiModel([go(1), go(2), go(3)], [rejected])
    sink = Sink()
    state = drive(Planner(model, ToolRegistry()), spec(PiCompactionConfig(
        reserve_tokens=reserve, keep_recent_tokens=keep, context_window=window)), 3, sink=sink)
    assert {"prompt_tokens": 900, "completion_tokens": 64} in sink.usage
    assert sink.steps == 3 + 1  # three decision requests and the rejected summary request
    assert state.decisions[-1].planner_steps == 2  # summary request + the decision
    (event,) = sink.pi()
    assert event["status"] == pc.STATUS_FAILED


def test_a_summary_that_would_exceed_the_round_step_cap_is_not_requested() -> None:
    probe = _drive_probe()
    window = _tokens(probe[2]) + 10
    reserve = window - _tokens(probe[1])
    keep = estimate_tokens(probe[2][3]) + estimate_tokens(probe[2][4])
    model = PiModel([go(1), go(2), go(3)], [summary_reply("S")])
    sink = Sink()
    drive(Planner(model, ToolRegistry()), spec(PiCompactionConfig(
        reserve_tokens=reserve, keep_recent_tokens=keep, context_window=window),
        max_planner_steps_per_round=1), 3, sink=sink)
    assert model.summary_calls == [] and sink.steps == 3  # the decision requests only
    (event,) = sink.pi()
    assert (event["status"], event["reason"]) == (pc.STATUS_SKIPPED, "planner_step_budget")
    assert model.calls[2] == probe[2]


# (5) compaction runs before the client's own preflight would refuse the request.
def test_compaction_runs_when_the_client_preflight_estimate_is_over_its_budget() -> None:
    from base_harness.context_compaction import estimate_client_input_tokens

    probe = _drive_probe()
    client = [estimate_client_input_tokens(PiModel([]), call, []) for call in probe]
    budget = (client[1] + client[2]) // 2
    assert client[1] <= budget < client[2]
    keep = estimate_tokens(probe[2][3]) + estimate_tokens(probe[2][4])
    model = PiModel([go(1), go(2), go(3)], [summary_reply("S")])
    model.model_config = SimpleNamespace(
        context_window_tokens=budget + 1000, context_output_reserve_tokens=1000,
        max_output_tokens=None)
    sink = Sink()
    # Pi's own threshold is far away: only the client's preflight would refuse round 3.
    drive(Planner(model, ToolRegistry()), spec(PiCompactionConfig(
        keep_recent_tokens=keep, context_window=10_000_000)), 3, sink=sink)
    (event,) = sink.pi()
    assert event["status"] == pc.STATUS_COMPACTED and event["client_preflight_over"] is True
    assert model.calls[2][1] == Message("user", pc.summary_message_text("S"))


# (6) a summary larger than what it replaces is never kept.
def test_a_summary_that_does_not_shrink_the_request_is_not_kept() -> None:
    probe = _drive_probe()
    window = _tokens(probe[2]) + 10
    reserve = window - _tokens(probe[1])
    keep = estimate_tokens(probe[2][3]) + estimate_tokens(probe[2][4])
    bloated = summary_reply("x" * 40_000)
    model = PiModel([go(1), go(2), go(3)], [bloated])
    sink = Sink()
    planner = Planner(model, ToolRegistry())
    drive(planner, spec(PiCompactionConfig(
        reserve_tokens=reserve, keep_recent_tokens=keep, context_window=window)), 3, sink=sink)
    (event,) = sink.pi()
    assert (event["status"], event["reason"]) == (pc.STATUS_FAILED, "summary_not_smaller")
    assert model.calls[2] == probe[2]  # the fitting history was kept
    assert planner.pi_transcripts.state("r").summary is None


@pytest.mark.parametrize("original_fits", [True, False])
def test_shorter_summary_that_breaks_client_budget_preserves_history(original_fits) -> None:
    from base_harness.context_compaction import estimate_client_input_tokens

    probe = _drive_probe()
    original = probe[2]
    keep = _tokens(original[3:5])
    window = _tokens(original) + 10
    # Fewer UTF-16 units, but three UTF-8 bytes per character on the wire.
    summary = "한" * (_tokens(original[1:3]) * 2)
    candidate = [original[0], u(pc.summary_message_text(summary)), *original[3:]]
    model = PiModel([go(1), go(2), go(3)], [summary_reply(summary)])
    budget = estimate_client_input_tokens(model, original, []) - (0 if original_fits else 1)
    assert _tokens(candidate) < _tokens(original)
    assert estimate_client_input_tokens(model, candidate, []) > budget
    model.model_config = SimpleNamespace(
        context_window_tokens=budget + 1000, context_output_reserve_tokens=1000,
    )
    sink = Sink()
    planner = Planner(model, ToolRegistry())
    objective = spec(PiCompactionConfig(
        reserve_tokens=window - _tokens(probe[1]), keep_recent_tokens=keep,
        context_window=window))
    if original_fits:
        drive(planner, objective, 3, sink=sink)
        assert model.calls[2] == original
        assert sink.steps == 4
    else:
        with pytest.raises(PlannerError, match="exceeds the client input budget"):
            drive(planner, objective, 3, sink=sink)
        assert len(model.calls) == 2 and sink.steps == 3
    (event,) = sink.pi()
    assert event["status"] == pc.STATUS_FAILED
    assert event["client_preflight_over"] is not original_fits
    assert planner.pi_transcripts.state("r").summary is None


def test_when_neither_request_fits_the_window_no_summary_is_committed() -> None:
    probe = _drive_probe()
    window = _tokens(probe[1]) + 1
    keep = _tokens(probe[2][3:5])
    candidate = [probe[2][0], u(pc.summary_message_text("S")), *probe[2][3:]]
    assert window < _tokens(candidate) < _tokens(probe[2])
    model = PiModel([go(1), go(2)], [summary_reply("S")])
    planner = Planner(model, ToolRegistry())
    sink = Sink()
    with pytest.raises(PlannerError, match="exceeds the planner context window"):
        drive(planner, spec(PiCompactionConfig(
            reserve_tokens=1, keep_recent_tokens=keep, context_window=window)), 3, sink=sink)
    (event,) = sink.pi()
    assert event["status"] == pc.STATUS_FAILED
    assert event["estimated_tokens_after"] == _tokens(candidate)
    assert len(model.calls) == 2 and sink.steps == 3
    assert planner.pi_transcripts.state("r").summary is None


# (7) tool results are truncated in UTF-16 code units, as JavaScript's sliceHead.
def test_tool_result_truncation_counts_utf16_code_units() -> None:
    emoji = "\U0001F600"
    text = serialize_conversation([tool(emoji * 1001)])
    assert text == "[Tool result]: " + emoji * 1000 + "\n\n[... 2 more characters truncated]"
    # A cut inside a surrogate pair keeps the whole characters before it.
    text = serialize_conversation([tool("a" + emoji * 1000)])
    assert text == "[Tool result]: a" + emoji * 999 + "\n\n[... 1 more characters truncated]"
    assert serialize_conversation([tool(emoji * 1000)]) == "[Tool result]: " + emoji * 1000


@pytest.mark.parametrize("cause", ["nothing", "steps", "error", "larger"])
def test_client_refusal_never_returns_original(cause):
    registry = pc.PlannerPiTranscripts()
    reply = ModelError("unavailable") if cause == "error" else summary_reply("x" * 5000)
    model = PiModel([], [reply])
    events, steps = [], []
    options = dict(
        system_prompt="s", withholding=(), model=model, payload={},
        settings=PiCompactionSettings(keep_recent_tokens=1, context_window=100000),
    )
    decisions = ()
    if cause != "nothing":
        first = registry.begin(
            "r", decisions=(), round_index=1, initial_content="x" * 1000, **options,
        )
        first.accept('{"action":"continue","summary":"s"}', usage=None)
        decisions = (go_decision(),)
    with pytest.raises(PiCompactionError):
        registry.begin(
            "r", decisions=decisions, round_index=len(decisions) + 1, initial_content="{}",
            client_over=lambda _: True, max_summary_requests=0 if cause == "steps" else 1,
            on_step=lambda: steps.append(1), on_event=lambda **data: events.append(data),
            **options,
        )
    assert len(steps) == len(model.summary_calls) == int(cause in ("error", "larger"))
    (event,) = events
    assert event["client_preflight_over"] and event["tokens_before"] < event["context_window"]
    assert event.get("reason") or event.get("error")
    state = registry.state("r")
    assert state.summary is None and state.compaction_count == 0
    assert [e.content for e in state.entries] == (
        [] if not decisions else ["x" * 1000, '{"action":"continue","summary":"s"}']
    )


def test_pi_mutable_values_replace_on_commit_and_retry():
    state = PiTranscriptState()
    decisions = []
    current = {}
    for n, items in enumerate((["a", "b"], ["b"], [], ["a"], ["a", "b", "a"], ["b", "a", "a"]), 1):
        payload = {
            "round_index": n, "items": items, "changing": ["a"] if n == 2 else "x",
            "prior_summaries": list(range(n)),
        }
        if n != 2:
            payload.update(frontier_summary={"open": 1}, requirement_progress=[1])
        draft = state.draft(payload, n, json.dumps(payload))
        if n == 1:
            current = json.loads(draft.user_content)
        else:
            before = state.to_dict()
            state.accept(draft, "{}", usage_tokens=None)
            state.settle(decisions)
            assert state.to_dict() == before
            retry = state.draft(payload, n, json.dumps(payload))
            assert retry.user_content == draft.user_content
            update = json.loads(retry.user_content)
            for key in update.get("withdrawn_fields", []):
                del current[key]
            for key in ("round_index", "frontier_summary", "requirement_progress"):
                if key in update:
                    current[key] = update[key]
            additions = update["round_results"].pop("prior_summaries")
            assert additions == [n - 1]
            current["prior_summaries"].extend(additions)
            current.update(update["round_results"])
            assert current == payload
        state.accept(draft, '{"action":"continue"}', usage_tokens=None)
        decisions.append(replace(go_decision(), round_index=n))
        state.settle(decisions)
        state = PiTranscriptState.from_dict(json.loads(json.dumps(state.to_dict())))


def _resume_round(registry, decisions, *, initial="fresh"):
    return registry.begin(
        "r", decisions=decisions, round_index=len(decisions) + 1,
        initial_content=initial, payload={}, system_prompt="s", withholding=(),
        model=PiModel([]), settings=PiCompactionSettings(),
    )


def test_pi_restored_history_is_checked_before_settling_pending():
    registry = pc.PlannerPiTranscripts()
    first = _resume_round(registry, (), initial="old input")
    first.accept('{"action":"continue","summary":"s"}', usage=None)
    decision = go_decision()
    second = _resume_round(registry, (decision,))
    second.accept('{"action":"continue","summary":"second"}', usage=None)
    data = registry.export("r")
    resumed = pc.PlannerPiTranscripts()
    with pytest.raises(ValueError):
        resumed.restore("other", data)
    recorded = replace(decision, round_index=2, summary="second")
    for history in (
        (replace(decision, summary="another run"), recorded),
        (decision, replace(recorded, summary="another run")),
        (decision, recorded, recorded),
    ):
        resumed.restore("r", data)
        assert _resume_round(resumed, history).messages == [Message("system", "s"), u("fresh")]
    # Only the first round was recorded. A retry drops the pending assistant, not round one.
    resumed.restore("r", data)
    assert _resume_round(resumed, (decision,)).messages == second.messages


@pytest.mark.parametrize("invalid", ["duplicate", "role", "orphan", "order"])
def test_pi_restore_rejects_disconnected_transcripts(invalid):
    registry = pc.PlannerPiTranscripts()
    decision = go_decision()
    for n in range(3):
        history = tuple(replace(decision, round_index=i + 1) for i in range(n))
        _resume_round(registry, history).accept('{"action":"continue","summary":"s"}', usage=None)
    data = registry.export("r")
    if invalid == "duplicate":
        data["pending"]["draft"]["round_index"] = 2
    elif invalid == "role":
        data["entries"][1]["role"] = "user"
    elif invalid == "order":
        data["entries"][2]["round_index"] = data["entries"][3]["round_index"] = 1
    else:
        data.update(entries=[], summary="old", compaction_count=1, compacted_message_count=4,
                    first_kept_round_index=None)
    with pytest.raises(ValueError):
        pc.PlannerPiTranscripts().restore("r", data)


def test_split_turn_restore_keeps_leading_assistant_and_rejects_legacy_hashes():
    registry = pc.PlannerPiTranscripts()
    reply = '{"action":"continue","summary":"s"}'
    _resume_round(registry, (), initial="head" * 1000).accept(reply, usage=None)
    history = (go_decision(),)
    compacted = registry.begin(
        "r", decisions=history, round_index=2, initial_content="fresh", payload={},
        system_prompt="s", withholding=(), model=PiModel([], [summary_reply("saved")]),
        settings=PiCompactionSettings(keep_recent_tokens=1),
        client_over=lambda request: len(request[1].content) > 3000,
    )
    assert compacted.messages[2] == a(reply)
    data = registry.export("r")
    assert data["compacted_message_count"] == 1 and data["entries"][0]["role"] == "assistant"
    resumed = pc.PlannerPiTranscripts()
    resumed.restore("r", data)
    assert _resume_round(resumed, history).messages == compacted.messages
    del data["policy_version"]
    resumed.restore("r", data)
    assert _resume_round(resumed, history).messages == [Message("system", "s"), u("fresh")]
