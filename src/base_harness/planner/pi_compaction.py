"""Pi coding agent's chronological full-text stacking and LLM compaction (Iter53).

`context_mode="pi_compaction"` is an A/B baseline: the planner keeps one chronological,
append-only conversation per run and, like Pi (`badlogic/pi-mono`,
`packages/coding-agent/src/core/compaction/compaction.ts` and `utils.ts`), replaces its oldest
part with an LLM-written summary once the estimated context exceeds `context_window -
reserve_tokens`. The first part of this module is a port of those two files:

* token estimation (`estimate_tokens`: `ceil(chars / 4)` over UTF-16 code units, as JavaScript's
  `String.length` counts them; `estimate_context_tokens`: the provider usage of the last valid
  assistant turn plus estimates of the trailing messages),
* `should_compact`, `find_cut_point` (never at a tool result; split-turn detection),
* `serialize_conversation` (`[User]:` / `[Assistant]:` / `[Assistant tool calls]:` /
  `[Tool result]:`, tool results head-truncated at 2000 characters),
* the exact summarization prompts, `prepare_compaction` and `run_compaction` (one stateless
  request without tools per summary; an error, length-capped, refused, empty or tool-calling
  response is rejected and never becomes a checkpoint, as Pi's `getSummarizationFailure`).

What is not ported, and why: Pi's file-operation lists (`<read-files>` / `<modified-files>`)
track its coding tools; the planner has no file tools. Pi's session entries without context
(metadata) do not exist here, so the cut point never moves over them. Pi's retry wrapper
around the summary call is the model client's own retry policy here.

The second part (`PiTranscriptState`, `PlannerPiTranscripts`) holds the planner conversation:

    [system, (compaction summary)?, initial_user, assistant_1, user_2, assistant_2, ...]

`initial_user` is the whole legacy payload of the first round. Each later user message holds the
results since the previous decision: new items of append-only histories, other
payload fields whose value changed, fields no longer present, and the current `round_index`,
`remaining_budgets` (and `frontier_summary` / `requirement_progress` when the run has them).
A round's user message and its decision are committed together once the engine has recorded
that round (`settle`); a round the engine did not record is dropped and its results are sent
again with the next round. Rule D (Iter43): every message is scrubbed with the current
needles when it is sent, so a record withheld after it was first sent is not sent again.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from base_harness.deadline import DeadlineExceeded
from base_harness.discovery_release import WITHHELD_TEXT, rule_d_matches, unreleased_records
from base_harness.discovery_release import needles as release_needles
from base_harness.errors import ModelError
from base_harness.prompts import load_prompt
from base_harness.protocols import ModelClient, complete_phase, decision_outcome
from base_harness.types import (
    CONTEXT_MODE_NORMA_COMPACTION,
    CONTEXT_MODE_PI_COMPACTION,
    CONTEXT_MODE_STRIX_COMPACTION,
    NORMA_COMPACTION_KEEP_RECENT_MESSAGES_DEFAULT,
    PI_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT,
    PI_COMPACTION_RESERVE_TOKENS_DEFAULT,
    STRIX_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT,
    FinishReason,
    Message,
    ModelResponse,
    PiCompactionConfig,
    to_jsonable,
)

# Context window used when neither the settings nor the planner model name one.
FALLBACK_CONTEXT_WINDOW = 131072
# Maximum characters of a tool result in a serialized summary request (Pi utils.ts).
TOOL_RESULT_MAX_CHARS = 2000
# The model exchange phase of a summary request (`protocols.complete_phase`).
SUMMARY_PHASE = "planner_compaction"
# Value of `kind` in the planner's `guard` events for compaction. A log contract.
EVENT_KIND = "pi_compaction"
# Values of the event's `status`. A log contract.
STATUS_COMPACTED = "compacted"
STATUS_FAILED = "failed"
STATUS_SKIPPED = "skipped"

# Pi messages.ts: how a compaction summary is shown to the model (a user message).
COMPACTION_SUMMARY_PREFIX = (
    "The conversation history before this point was compacted into the following summary:"
    "\n\n<summary>\n"
)
COMPACTION_SUMMARY_SUFFIX = "\n</summary>"

# ----------------------------------------------------------------------------- Pi prompts
SUMMARIZATION_SYSTEM_PROMPT = """You are a context summarization assistant. Your task is to read a conversation between a user and an AI assistant, then produce a structured summary following the exact format specified.

Do NOT continue the conversation. Do NOT respond to any questions in the conversation. ONLY output the structured summary."""  # noqa: E501

SUMMARIZATION_PROMPT = """The messages above are a conversation to summarize. Create a structured context checkpoint summary that another LLM will use to continue the work.

Use this EXACT format:

## Goal
[What is the user trying to accomplish? Can be multiple items if the session covers different tasks.]

## Constraints & Preferences
- [Any constraints, preferences, or requirements mentioned by user]
- [Or "(none)" if none were mentioned]

## Progress
### Done
- [x] [Completed tasks/changes]

### In Progress
- [ ] [Current work]

### Blocked
- [Issues preventing progress, if any]

## Key Decisions
- **[Decision]**: [Brief rationale]

## Next Steps
1. [Ordered list of what should happen next]

## Critical Context
- [Any data, examples, or references needed to continue]
- [Or "(none)" if not applicable]

Keep each section concise. Preserve exact file paths, function names, and error messages."""  # noqa: E501

UPDATE_SUMMARIZATION_INSTRUCTIONS = """Update the existing structured summary with new information. RULES:
- PRESERVE all existing information from the previous summary
- ADD new progress, decisions, and context from the new messages
- UPDATE the Progress section: move items from "In Progress" to "Done" when completed
- UPDATE "Next Steps" based on what was accomplished
- PRESERVE exact file paths, function names, and error messages
- If something is no longer relevant, you may remove it

Use this EXACT format:

## Goal
[Preserve existing goals, add new ones if the task expanded]

## Constraints & Preferences
- [Preserve existing, add new ones discovered]

## Progress
### Done
- [x] [Include previously done items AND newly completed items]

### In Progress
- [ ] [Current work - update based on progress]

### Blocked
- [Current blockers - remove if resolved]

## Key Decisions
- **[Decision]**: [Brief rationale] (preserve all previous, add new)

## Next Steps
1. [Update based on current state]

## Critical Context
- [Preserve important context, add new if needed]

Keep each section concise. Preserve exact file paths, function names, and error messages."""  # noqa: E501

UPDATE_SUMMARIZATION_PROMPT = (
    "The messages above are NEW conversation messages to incorporate into the existing summary "
    "provided in <previous-summary> tags.\n\n" + UPDATE_SUMMARIZATION_INSTRUCTIONS
)

TURN_PREFIX_SUMMARIZATION_PROMPT = """The messages above are earlier context from an ongoing conversation. Later messages are stored separately and do not need to be reconstructed.

Create a concise checkpoint of the user's request and the progress shown above. This checkpoint will be placed before the later messages so the conversation can continue with the necessary context.

## Original Request
[What did the user ask for?]

## Progress So Far
- [Key decisions and work completed in these messages]

## Context Needed to Continue
- [Information from these messages needed to understand the later work]

Only summarize information explicitly present above. Do not infer or recreate later messages."""  # noqa: E501


class PiCompactionError(Exception):
    """A summary could not be produced safely; nothing was changed."""


# ----------------------------------------------------------------------------- settings
@dataclass(frozen=True, slots=True)
class PiCompactionSettings:
    """Compaction settings for Pi, NORMA (message-count), and Strix (8K-token) modes."""

    enabled: bool = True
    reserve_tokens: int = PI_COMPACTION_RESERVE_TOKENS_DEFAULT
    keep_recent_tokens: int = PI_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT
    context_window: int | None = None
    keep_recent_messages: int | None = None

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("enabled must be a boolean")
        for key in ("reserve_tokens", "keep_recent_tokens"):
            value = getattr(self, key)
            if type(value) is not int or value < 0:
                raise ValueError(f"{key} must be a non-negative integer")
        if self.context_window is not None and (
            type(self.context_window) is not int or self.context_window < 1
        ):
            raise ValueError("context_window must be a positive integer or None")
        if self.keep_recent_messages is not None and (
            type(self.keep_recent_messages) is not int or self.keep_recent_messages < 1
        ):
            raise ValueError("keep_recent_messages must be a positive integer or None")

    @classmethod
    def from_config(
        cls,
        config: PiCompactionConfig | None,
        *,
        context_mode: str = CONTEXT_MODE_PI_COMPACTION,
    ) -> PiCompactionSettings:
        default_keep_tokens = (
            STRIX_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT
            if context_mode == CONTEXT_MODE_STRIX_COMPACTION
            else PI_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT
        )
        default_keep_messages = (
            NORMA_COMPACTION_KEEP_RECENT_MESSAGES_DEFAULT
            if context_mode == CONTEXT_MODE_NORMA_COMPACTION
            else None
        )
        if config is None:
            return cls(
                keep_recent_tokens=default_keep_tokens,
                keep_recent_messages=default_keep_messages,
            )
        return cls(
            reserve_tokens=config.reserve_tokens,
            keep_recent_tokens=(
                default_keep_tokens
                if context_mode == CONTEXT_MODE_STRIX_COMPACTION
                and config.keep_recent_tokens == PI_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT
                else config.keep_recent_tokens
            ),
            context_window=config.context_window,
            keep_recent_messages=default_keep_messages,
        )


def resolve_context_window(settings: PiCompactionSettings, model: object) -> int:
    """The settings' window, else the planner model's `context_window_tokens`, else
    FALLBACK_CONTEXT_WINDOW."""
    if settings.context_window is not None:
        return settings.context_window
    window = getattr(getattr(model, "model_config", None), "context_window_tokens", None)
    if type(window) is int and window > 0:
        return window
    return FALLBACK_CONTEXT_WINDOW


# ----------------------------------------------------------------------------- messages
@dataclass(frozen=True, slots=True)
class CompactionSummaryMessage:
    """Pi's `compactionSummary` message: sent to the model as a user message."""

    summary: str

    @property
    def role(self) -> str:
        return "compactionSummary"

    def to_message(self) -> Message:
        return Message("user", summary_message_text(self.summary))


PiMessage = Message | CompactionSummaryMessage


def summary_message_text(summary: str) -> str:
    return COMPACTION_SUMMARY_PREFIX + summary + COMPACTION_SUMMARY_SUFFIX


def to_llm_messages(messages: Iterable[PiMessage]) -> list[Message]:
    """Pi's `convertToLlm`: a compaction summary becomes its user message."""
    return [m.to_message() if isinstance(m, CompactionSummaryMessage) else m for m in messages]


# ----------------------------------------------------------------------------- tokens
def _js_length(text: str) -> int:
    """JavaScript `String.length`: UTF-16 code units."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def _js_json(value: Any) -> str:
    """`JSON.stringify` of a JSON value (no whitespace)."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def estimate_tokens(message: PiMessage) -> int:
    """Pi's `estimateTokens`: `ceil(chars / 4)`, conservative (overestimates)."""
    if isinstance(message, CompactionSummaryMessage):
        return math.ceil(_js_length(message.summary) / 4)
    role = getattr(message, "role", None)
    if role in ("system", "user", "tool", "toolResult"):
        return math.ceil(_js_length(message.content) / 4)
    if role == "assistant":
        chars = _js_length(message.content)
        for call in message.tool_calls:
            arguments = (
                _js_json(call.arguments) if call.arguments is not None else call.raw_arguments
            )
            chars += _js_length(call.name) + _js_length(arguments)
        return math.ceil(chars / 4)
    return 0


def calculate_context_tokens(usage: Mapping[str, Any]) -> int:
    """Pi's `calculateContextTokens` on the normalized usage of a `ModelResponse`.

    `total_tokens` when present, else `prompt_tokens + completion_tokens` (the adapters'
    `prompt_tokens` already include cache reads and writes).
    """
    def count(key: str) -> int:
        value = usage.get(key) if isinstance(usage, Mapping) else None
        return value if type(value) is int and value > 0 else 0

    return count("total_tokens") or count("prompt_tokens") + count("completion_tokens")


@dataclass(frozen=True, slots=True)
class ContextUsageEstimate:
    tokens: int
    usage_tokens: int
    trailing_tokens: int
    last_usage_index: int | None


def estimate_context_tokens(
    messages: Sequence[PiMessage],
    last_usage_tokens: int | None = None,
    last_usage_index: int | None = None,
) -> ContextUsageEstimate:
    """Pi's `estimateContextTokens`: the provider usage of the last valid assistant turn
    (`last_usage_index`, an assistant message of `messages`) plus estimates of the messages
    after it. Without a valid usage, for example after a compaction invalidated it, every
    message is estimated."""
    valid = (
        type(last_usage_tokens) is int and last_usage_tokens > 0
        and type(last_usage_index) is int and 0 <= last_usage_index < len(messages)
        and getattr(messages[last_usage_index], "role", None) == "assistant"
    )
    if not valid:
        estimated = sum(estimate_tokens(message) for message in messages)
        return ContextUsageEstimate(estimated, 0, estimated, None)
    assert last_usage_tokens is not None and last_usage_index is not None
    trailing = sum(estimate_tokens(message) for message in messages[last_usage_index + 1:])
    return ContextUsageEstimate(
        last_usage_tokens + trailing, last_usage_tokens, trailing, last_usage_index
    )


def should_compact(
    context_tokens: int, context_window: int, settings: PiCompactionSettings
) -> bool:
    """Pi's `shouldCompact`."""
    if not settings.enabled:
        return False
    return context_tokens > context_window - settings.reserve_tokens


# ----------------------------------------------------------------------------- cut point
def _is_cut_point(message: PiMessage) -> bool:
    """A user, assistant or summary message; never a tool result (it must follow its call)."""
    if isinstance(message, CompactionSummaryMessage):
        return True
    return getattr(message, "role", None) in ("user", "assistant")


def _is_turn_start(message: PiMessage) -> bool:
    if isinstance(message, CompactionSummaryMessage):
        return True
    return getattr(message, "role", None) == "user"


def find_turn_start_index(
    messages: Sequence[PiMessage], index: int, start_index: int
) -> int:
    """The user message that starts the turn containing `index`, or -1."""
    for i in range(index, start_index - 1, -1):
        if _is_turn_start(messages[i]):
            return i
    return -1


@dataclass(frozen=True, slots=True)
class CutPointResult:
    first_kept_index: int
    # The user message that starts the turn being split, or -1 when no turn is split.
    turn_start_index: int
    is_split_turn: bool


def find_cut_point(
    messages: Sequence[PiMessage], start_index: int, end_index: int, keep_recent_tokens: int
) -> CutPointResult:
    """Pi's `findCutPoint` over `messages[start_index:end_index]`.

    Walks back from the newest message, adding estimated tokens until at least
    `keep_recent_tokens` are kept, then cuts at the closest valid cut point at or after that
    message (a user or assistant message, never a tool result; trailing tool results that
    exceed the budget alone keep their assistant call). Cutting at an assistant message
    splits its turn.
    """
    cut_points = [i for i in range(start_index, end_index) if _is_cut_point(messages[i])]
    if not cut_points:
        return CutPointResult(start_index, -1, False)
    accumulated = 0
    cut_index = cut_points[0]
    for i in range(end_index - 1, start_index - 1, -1):
        tokens = estimate_tokens(messages[i])
        if tokens == 0:
            continue
        accumulated += tokens
        if accumulated >= keep_recent_tokens:
            cut_index = next((c for c in cut_points if c >= i), cut_points[-1])
            break
    starts_turn = _is_turn_start(messages[cut_index])
    turn_start = -1 if starts_turn else find_turn_start_index(messages, cut_index, start_index)
    return CutPointResult(cut_index, turn_start, not starts_turn and turn_start != -1)


def find_cut_point_by_messages(
    messages: Sequence[PiMessage], start_index: int, end_index: int, keep_recent_messages: int
) -> CutPointResult:
    """NORMA v0.4.3 message-count compaction boundary over `messages[start_index:end_index]`.

    Keeps the most recent `keep_recent_messages` (default 8) messages and snaps to the
    closest valid cut point at or after that boundary so tool results are never orphaned.
    """
    cut_points = [i for i in range(start_index, end_index) if _is_cut_point(messages[i])]
    if not cut_points:
        return CutPointResult(start_index, -1, False)
    target = max(start_index, end_index - keep_recent_messages)
    if target <= start_index:
        return CutPointResult(start_index, -1, False)
    cut_index = next((c for c in cut_points if c >= target), cut_points[-1])
    starts_turn = _is_turn_start(messages[cut_index])
    turn_start = -1 if starts_turn else find_turn_start_index(messages, cut_index, start_index)
    return CutPointResult(cut_index, turn_start, not starts_turn and turn_start != -1)


# ----------------------------------------------------------------------------- serialization
def _slice_head_utf16(text: str, max_units: int) -> str:
    """Pi's `sliceHead`: the first `max_units` UTF-16 code units, never ending on the high half
    of a surrogate pair."""
    units = text.encode("utf-16-le", "surrogatepass")
    head = units[:2 * max_units]
    if head and 0xD800 <= int.from_bytes(head[-2:], "little") <= 0xDBFF:
        head = head[:-2]
    return head.decode("utf-16-le", "surrogatepass")


def _truncate_for_summary(text: str, max_chars: int) -> str:
    """Pi's `truncateForSummary`: lengths in UTF-16 code units, as JavaScript counts them."""
    length = _js_length(text)
    if length <= max_chars:
        return text
    return (
        f"{_slice_head_utf16(text, max_chars)}\n\n"
        f"[... {length - max_chars} more characters truncated]"
    )


def serialize_conversation(
    messages: Sequence[PiMessage], tool_result_max_chars: int = TOOL_RESULT_MAX_CHARS
) -> str:
    """Pi's `serializeConversation`: plain text, so the summarizer does not continue it."""
    parts: list[str] = []
    for message in to_llm_messages(messages):
        if message.role == "user":
            if message.content:
                parts.append(f"[User]: {message.content}")
        elif message.role == "assistant":
            calls = []
            for call in message.tool_calls:
                arguments = call.arguments if isinstance(call.arguments, dict) else {}
                rendered = ", ".join(f"{key}={_js_json(value)}" for key, value in arguments.items())
                calls.append(f"{call.name}({rendered})")
            if message.content:
                parts.append(f"[Assistant]: {message.content}")
            if calls:
                parts.append(f"[Assistant tool calls]: {'; '.join(calls)}")
        elif message.role in ("tool", "toolResult") and message.content:
            text = _truncate_for_summary(message.content, tool_result_max_chars)
            parts.append(f"[Tool result]: {text}")
    return "\n\n".join(parts)


# ----------------------------------------------------------------------------- summarization
def get_summarization_failure(response: ModelResponse, label: str) -> str | None:
    """Pi's `getSummarizationFailure` plus its tool-call and empty-text checks.

    A length stop holds partial text and must never become a checkpoint. A refusal or any
    other abnormal stop is Pi's `error` stop.
    """
    reason = response.finish_reason
    if reason is FinishReason.LENGTH:
        return f"{label} failed: generation hit the token cap and the summary is incomplete"
    if response.message.tool_calls or reason is FinishReason.TOOL_CALLS:
        return f"{label} attempted to call a tool"
    if reason is not FinishReason.STOP or response.message.role != "assistant":
        return f"{label} failed: {getattr(reason, 'value', reason)}"
    if not response.message.content.strip():
        return f"{label} failed: the summary is empty"
    return None


# Called once per summary request the client attempted (a model step), with the usage of its
# response: an empty mapping when the request failed without one. Rejected replies (length,
# error, refusal, tool call, empty) report their usage too: their tokens were spent.
AttemptCallback = Callable[[Mapping[str, int]], None]


def _usage_of(response: ModelResponse) -> dict[str, int]:
    return {
        str(key): value for key, value in dict(response.usage or {}).items()
        if type(value) is int and not isinstance(value, bool)
    }


def _complete_summarization(
    model: ModelClient, prompt_text: str, label: str, phase: str,
    on_attempt: AttemptCallback | None = None,
) -> tuple[str, dict[str, int]]:
    """One stateless request without tools: the summarization system prompt and one user
    message. The exchange record is closed accepted or rejected."""
    messages = [Message("system", SUMMARIZATION_SYSTEM_PROMPT), Message("user", prompt_text)]
    try:
        response = complete_phase(model, phase, messages, [])
    except DeadlineExceeded:
        raise
    except ModelError as exc:
        if on_attempt is not None:
            on_attempt({})
        raise PiCompactionError(f"{label} failed: {exc}") from exc
    usage = _usage_of(response)
    if on_attempt is not None:
        on_attempt(usage)
    failure = get_summarization_failure(response, label)
    if failure is not None:
        decision_outcome(model, "not_checked", "rejected")
        raise PiCompactionError(failure)
    decision_outcome(model, "not_checked", "accepted")
    return response.message.content, usage


def generate_summary(
    messages: Sequence[PiMessage],
    model: ModelClient,
    *,
    previous_summary: str | None = None,
    custom_instructions: str | None = None,
    phase: str = SUMMARY_PHASE,
    on_attempt: AttemptCallback | None = None,
) -> tuple[str, dict[str, int]]:
    """Pi's `generateSummaryWithUsage`: the update prompt when a summary exists."""
    base_prompt = UPDATE_SUMMARIZATION_PROMPT if previous_summary else SUMMARIZATION_PROMPT
    if custom_instructions:
        base_prompt = f"{base_prompt}\n\nAdditional focus: {custom_instructions}"
    prompt_text = f"<conversation>\n{serialize_conversation(messages)}\n</conversation>\n\n"
    if previous_summary:
        prompt_text += f"<previous-summary>\n{previous_summary}\n</previous-summary>\n\n"
    prompt_text += base_prompt
    return _complete_summarization(model, prompt_text, "Summarization", phase, on_attempt)


def generate_turn_prefix_summary(
    messages: Sequence[PiMessage],
    model: ModelClient,
    *,
    custom_instructions: str | None = None,
    phase: str = SUMMARY_PHASE,
    on_attempt: AttemptCallback | None = None,
) -> tuple[str, dict[str, int]]:
    """Pi's `generateTurnPrefixSummary`."""
    prompt_text = (
        f"# Conversation\n{serialize_conversation(messages)}\n\n"
        f"# Instructions\n{TURN_PREFIX_SUMMARIZATION_PROMPT}"
    )
    if custom_instructions:
        prompt_text = f"{prompt_text}\n\nAdditional focus: {custom_instructions}"
    return _complete_summarization(
        model, prompt_text, "Turn prefix summarization", phase, on_attempt
    )


def combine_usage(first: Mapping[str, int], second: Mapping[str, int]) -> dict[str, int]:
    out = dict(first)
    for key, value in second.items():
        out[key] = out.get(key, 0) + value
    return out


@dataclass(frozen=True, slots=True)
class CompactionPreparation:
    """Pi's `CompactionPreparation` over one conversation (indexes into it)."""

    first_kept_index: int
    messages_to_summarize: tuple[PiMessage, ...]
    turn_prefix_messages: tuple[PiMessage, ...]
    kept_messages: tuple[PiMessage, ...]
    is_split_turn: bool
    tokens_before: int
    previous_summary: str | None
    settings: PiCompactionSettings
    # Tokens sent with every request whatever is compacted (system prompt, pending input).
    fixed_tokens: int = 0


@dataclass(frozen=True, slots=True)
class PiCompactionResult:
    summary: str
    first_kept_index: int
    tokens_before: int
    estimated_tokens_after: int
    usage: Mapping[str, int] = field(default_factory=dict)
    is_split_turn: bool = False


def prepare_compaction(
    messages: Sequence[PiMessage],
    settings: PiCompactionSettings,
    *,
    previous_summary: str | None = None,
    tokens_before: int | None = None,
    fixed_tokens: int = 0,
) -> CompactionPreparation | None:
    """Pi's `prepareCompaction` for the messages after the previous compaction.

    `messages` excludes the system prompt and the previous summary (`previous_summary`, used
    for the iterative update). None when there is nothing to summarize: the cut point keeps
    every message (one turn larger than `keep_recent_tokens`), or the list ends on a summary.
    `tokens_before` defaults to the estimate of the whole request.
    """
    if messages and isinstance(messages[-1], CompactionSummaryMessage):
        return None
    if settings.keep_recent_messages is not None:
        cut = find_cut_point_by_messages(
            messages, 0, len(messages), settings.keep_recent_messages
        )
    else:
        cut = find_cut_point(messages, 0, len(messages), settings.keep_recent_tokens)
    history_end = cut.turn_start_index if cut.is_split_turn else cut.first_kept_index

    def context(items: Sequence[PiMessage]) -> tuple[PiMessage, ...]:
        return tuple(m for m in items if getattr(m, "role", None) != "system")

    to_summarize = context(messages[:history_end])
    turn_prefix = (
        context(messages[cut.turn_start_index:cut.first_kept_index]) if cut.is_split_turn else ()
    )
    if not to_summarize and not turn_prefix:
        return None
    if tokens_before is None:
        tokens_before = fixed_tokens + sum(estimate_tokens(m) for m in messages) + (
            estimate_tokens(CompactionSummaryMessage(previous_summary).to_message())
            if previous_summary is not None else 0
        )
    return CompactionPreparation(
        first_kept_index=cut.first_kept_index,
        messages_to_summarize=to_summarize,
        turn_prefix_messages=turn_prefix,
        kept_messages=tuple(messages[cut.first_kept_index:]),
        is_split_turn=cut.is_split_turn,
        tokens_before=tokens_before,
        previous_summary=previous_summary,
        settings=settings,
        fixed_tokens=fixed_tokens,
    )


def summary_requests(preparation: CompactionPreparation) -> int:
    """How many summary requests `run_compaction` sends for `preparation` (model steps)."""
    if preparation.is_split_turn and preparation.turn_prefix_messages:
        return 1 + bool(preparation.messages_to_summarize)
    return 1


def run_compaction(
    preparation: CompactionPreparation,
    model: ModelClient,
    *,
    custom_instructions: str | None = None,
    phase: str = SUMMARY_PHASE,
    on_attempt: AttemptCallback | None = None,
) -> PiCompactionResult:
    """Pi's `compact`: one summary, or for a split turn the history summary (or the previous
    summary when nothing else precedes the turn) and a turn-prefix summary merged into one.

    Raises PiCompactionError without a result when any request fails; DeadlineExceeded
    propagates.
    """
    prep = preparation
    if prep.is_split_turn and prep.turn_prefix_messages:
        history = prep.previous_summary or "No prior history."
        usage: dict[str, int] = {}
        if prep.messages_to_summarize:
            history, usage = generate_summary(
                prep.messages_to_summarize, model, previous_summary=prep.previous_summary,
                custom_instructions=custom_instructions, phase=phase, on_attempt=on_attempt,
            )
        prefix, prefix_usage = generate_turn_prefix_summary(
            prep.turn_prefix_messages, model, custom_instructions=custom_instructions,
            phase=phase, on_attempt=on_attempt,
        )
        summary = f"{history}\n\n---\n\n**Turn Context (split turn):**\n\n{prefix}"
        usage = combine_usage(usage, prefix_usage)
    else:
        summary, usage = generate_summary(
            prep.messages_to_summarize, model, previous_summary=prep.previous_summary,
            custom_instructions=custom_instructions, phase=phase, on_attempt=on_attempt,
        )
    # Counted as sent: the summary inside its user message (Pi's estimate of a summary entry
    # counts the summary text alone).
    after = (
        prep.fixed_tokens + estimate_tokens(CompactionSummaryMessage(summary).to_message())
        + sum(estimate_tokens(m) for m in prep.kept_messages)
    )
    return PiCompactionResult(
        summary=summary, first_kept_index=prep.first_kept_index,
        tokens_before=prep.tokens_before, estimated_tokens_after=after, usage=usage,
        is_split_turn=prep.is_split_turn,
    )


# ============================================================================ planner state
# Payload keys never repeated in a round results message: the decisions are the assistant
# messages of the conversation, and the executed intents are in the summaries.
_SKIPPED_KEYS = frozenset({"prior_decisions", "executed_intent_ids"})
_APPEND_ONLY_KEYS = frozenset({"prior_summaries"})
# Payload keys sent with every round results message (current values).
_CURRENT_KEYS = ("round_index", "remaining_budgets", "frontier_summary", "requirement_progress")
_UPDATE_PROMPT = "planner/pi_round_update.md"
_STATE_VERSION = 1
_POLICY_VERSION = 2  # Mutable lists are whole values. Old cumulative hashes cannot be reused.


def _digest(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _term_digest(term: str) -> str:
    return hashlib.sha256(term.encode("utf-8", "surrogatepass")).hexdigest()[:32]


_FENCE = re.compile(r"\A\s*```(?:json)?\s*\n(?P<body>.*)\n\s*```\s*\Z", re.DOTALL)


def _decision_shape(content: str) -> tuple[str | None, tuple[str, ...]] | None:
    """`(action, intent IDs)` of a decision text, or None when it is not a JSON object."""
    match = _FENCE.match(content)
    text = match.group("body") if match else content
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    action = data.get("action")
    intents = data.get("intents")
    ids = tuple(
        str(item.get("id")) for item in intents if isinstance(item, dict)
    ) if isinstance(intents, list) else ()
    return (action if isinstance(action, str) else None), ids


# ----------------------------------------------------------------------------- rule D scrub
@dataclass(frozen=True, slots=True)
class Withholding:
    """What a planner request built from the current state must not show (Iter43 rule D).

    `needles` are rule D's needles (the shown text and note of every unreleased record), `ids`
    the discovery IDs of those records. Include the source identifiers in the match, since a
    summary can quote them independently of their discovery row. A message was built from an
    earlier state, so it may still carry a record withdrawn since (or withheld by a resume):
    every message is scrubbed with the current withholding whenever it is sent. A discovery
    row naming a withheld ID is withheld whole, so its source metadata goes with it.
    `released` are the needles and IDs of the records shown now; a payload item that matches
    one that was withheld at an earlier send is sent again (`PiTranscriptState.draft`).
    """

    needles: frozenset[str] = frozenset()
    ids: frozenset[str] = frozenset()
    released: frozenset[str] = frozenset()

    @property
    def terms(self) -> frozenset[str]:
        return self.needles | self.ids

    @classmethod
    def of(cls, value: Withholding | Iterable[str] | None) -> Withholding:
        """A Withholding, or one of plain rule D needles."""
        if isinstance(value, Withholding):
            return value
        return cls(needles=frozenset(value or ()))

    @classmethod
    def from_state(cls, state: Any) -> Withholding:
        withheld = unreleased_records(state)
        withheld_ids = {record.discovery_id for record in withheld}
        shown = [
            record for summary in state.summaries for record in summary.discoveries
            if record.discovery_id not in withheld_ids
        ]
        sources = {
            source for record in withheld for source in (
                record.source_intent_id, record.source_worker_run_id, record.source_call_id
            ) if source
        }
        return cls(
            needles=frozenset(sources.union(release_needles(withheld))),
            ids=frozenset(i for i in withheld_ids if i),
            released=frozenset(
                {*release_needles(shown), *(r.discovery_id for r in shown if r.discovery_id)}
            ),
        )


_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
_SIMPLE_ESCAPE = re.compile(r'\\([\\/"bfnrt])')
_SIMPLE_ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _unescaped(text: str) -> str:
    """`text` with JSON-style escapes (`\\uXXXX`, `\\/`, ...) decoded, so an escaped record
    is still found in a message that is not one plain JSON value."""
    if "\\" not in text:
        return text
    decoded = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
    decoded = _SIMPLE_ESCAPE.sub(lambda m: _SIMPLE_ESCAPES.get(m.group(1), m.group(1)), decoded)
    # Join valid pairs even if an unrelated escape is a lone surrogate.
    return decoded.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def _hits(text: str, terms: frozenset[str]) -> bool:
    """Rule D's match on `text` and on its unescaped form."""
    if not terms or not text:
        return False
    return rule_d_matches(text, terms) or rule_d_matches(_unescaped(text), terms)


def _strings(value: Any) -> Iterable[str]:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            for key, child in item.items():
                yield key
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


class _KeyWithheld(Exception):
    """An object key matches: the message cannot keep its shape."""


def _withheld_row(value: Any, ids: frozenset[str]) -> bool:
    if not ids or not isinstance(value, dict) or "discovery_id" not in value:
        return False
    identifier = value["discovery_id"]
    return not isinstance(identifier, str) or _hits(identifier, ids)


def _scrub_value(value: Any, withholding: Withholding) -> Any:
    terms = withholding.terms
    if isinstance(value, str):
        return WITHHELD_TEXT if _hits(value, terms) else value
    if _withheld_row(value, withholding.ids):
        return WITHHELD_TEXT  # the row and its source metadata
    if isinstance(value, dict):
        if any(_hits(key, terms) for key in value):
            raise _KeyWithheld
        return {key: _scrub_value(item, withholding) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub_value(item, withholding) for item in value]
    return value


def _carries(value: Any, withholding: Withholding) -> bool:
    if any(_hits(text, withholding.terms) for text in _strings(value)):
        return True
    stack = [value]
    while stack:
        item = stack.pop()
        if _withheld_row(item, withholding.ids):
            return True
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # A normal JSON decode discards earlier values, but replay sends the original bytes.
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise _KeyWithheld
    return obj


def _parsed_json(content: str) -> Any:
    """The JSON object or array of `content` (an outer code fence removed), else None."""
    match = _FENCE.match(content)
    for text in (content, match.group("body")) if match else (content,):
        try:
            value = json.loads(text, object_pairs_hook=_unique_object)
        except (ValueError, RecursionError):
            continue
        if isinstance(value, (dict, list)):
            return value
    return None


def scrub_text(
    content: str, withholding: Withholding | Iterable[str], *, structured: bool = True
) -> str:
    """`content` with everything the current withholding covers withheld; unchanged when
    nothing matches.

    A JSON message (also inside an outer code fence) keeps its shape: each matching string
    and each discovery row naming a withheld ID reads `[withheld]`; a matching key withholds
    the whole message. Strings are matched as written and with JSON escapes decoded.
    `structured` messages (the planner's own JSON messages and the model's decisions) that
    are not one JSON value are withheld whole as soon as anything is withheld (fail closed,
    as `round_session` treats them). Free text (`structured=False`, a compaction summary) is
    withheld line by line, matched also with escapes decoded, and whole when a match spans
    lines.
    """
    withholding = Withholding.of(withholding)
    terms = withholding.terms
    if not terms:
        return content
    try:
        value = _parsed_json(content)
    except _KeyWithheld:
        return WITHHELD_TEXT
    if value is not None:
        if not _carries(value, withholding):
            return WITHHELD_TEXT if _hits(content, terms) else content
        try:
            scrubbed = _json(_scrub_value(value, withholding))
        except (_KeyWithheld, RecursionError):
            return WITHHELD_TEXT
        return WITHHELD_TEXT if _hits(scrubbed, terms) else scrubbed
    if structured:
        return WITHHELD_TEXT
    if not _hits(content, terms):
        return content
    joined = "\n".join(
        WITHHELD_TEXT if _hits(line, terms) else line for line in content.split("\n")
    )
    return WITHHELD_TEXT if _hits(joined, terms) else joined


# ----------------------------------------------------------------------------- state
@dataclass(frozen=True, slots=True)
class TranscriptEntry:
    """One committed conversation message. `round_index` is the planning round it belongs
    to: a round's user message (its input) and its assistant decision share it."""

    role: str
    content: str
    round_index: int

    def to_dict(self) -> dict[str, Any]:
        return {"role": self.role, "content": self.content, "round_index": self.round_index}

    @classmethod
    def from_dict(cls, data: Any) -> TranscriptEntry:
        if (
            not isinstance(data, Mapping) or set(data) != {"role", "content", "round_index"}
            or data["role"] not in ("user", "assistant")
            or not isinstance(data["content"], str)
            or type(data["round_index"]) is not int or data["round_index"] < 1
        ):
            raise ValueError("invalid pi transcript entry")
        return cls(data["role"], data["content"], data["round_index"])


@dataclass(slots=True)
class RoundDraft:
    """A round's user message before the round is accepted and recorded."""

    round_index: int
    user_content: str
    item_hashes: dict[str, list[str]]
    value_hashes: dict[str, str]
    withdrawn: list[str]
    notes_consumed: int
    # Digests of `withheld_seen` terms this message sends again (removed when committed).
    resurfaced: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "round_index": self.round_index, "user_content": self.user_content,
            "item_hashes": {k: list(v) for k, v in self.item_hashes.items()},
            "value_hashes": dict(self.value_hashes), "withdrawn": list(self.withdrawn),
            "notes_consumed": self.notes_consumed, "resurfaced": list(self.resurfaced),
        }

    @classmethod
    def from_dict(cls, data: Any) -> RoundDraft:
        if not isinstance(data, Mapping):
            raise ValueError("invalid pi transcript draft")
        try:
            draft = cls(
                round_index=data["round_index"], user_content=data["user_content"],
                item_hashes={str(k): [str(h) for h in v] for k, v in data["item_hashes"].items()},
                value_hashes={str(k): str(v) for k, v in data["value_hashes"].items()},
                withdrawn=[str(k) for k in data["withdrawn"]],
                notes_consumed=data["notes_consumed"],
                resurfaced=[str(k) for k in data.get("resurfaced", ())],
            )
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("invalid pi transcript draft") from exc
        if (
            type(draft.round_index) is not int or draft.round_index < 1
            or not isinstance(draft.user_content, str)
            or type(draft.notes_consumed) is not int or draft.notes_consumed < 0
        ):
            raise ValueError("invalid pi transcript draft")
        return draft


@dataclass(slots=True)
class PendingRound:
    """An accepted round whose decision the engine has not been seen to record yet."""

    draft: RoundDraft
    assistant_content: str
    model_action: str | None
    model_intent_ids: tuple[str, ...]
    usage_tokens: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "draft": self.draft.to_dict(), "assistant_content": self.assistant_content,
            "model_action": self.model_action, "model_intent_ids": list(self.model_intent_ids),
            "usage_tokens": self.usage_tokens,
        }

    @classmethod
    def from_dict(cls, data: Any) -> PendingRound:
        if not isinstance(data, Mapping):
            raise ValueError("invalid pi transcript pending round")
        try:
            pending = cls(
                draft=RoundDraft.from_dict(data["draft"]),
                assistant_content=data["assistant_content"],
                model_action=data["model_action"],
                model_intent_ids=tuple(str(i) for i in data["model_intent_ids"]),
                usage_tokens=data["usage_tokens"],
            )
        except (KeyError, TypeError) as exc:
            raise ValueError("invalid pi transcript pending round") from exc
        if (
            not isinstance(pending.assistant_content, str)
            or not (pending.model_action is None or isinstance(pending.model_action, str))
            or not (pending.usage_tokens is None or type(pending.usage_tokens) is int)
        ):
            raise ValueError("invalid pi transcript pending round")
        return pending


@dataclass(slots=True)
class PiTranscriptState:
    """One run's chronological planner conversation (JSON-serializable for checkpoints)."""

    entries: list[TranscriptEntry] = field(default_factory=list)
    summary: str | None = None
    compaction_count: int = 0
    # Messages folded into the summary so far (they are no longer kept).
    compacted_message_count: int = 0
    item_hashes: dict[str, set[str]] = field(default_factory=dict)
    value_hashes: dict[str, str] = field(default_factory=dict)
    # Provider usage of the request that produced `entries[last_usage_entry]` (an assistant
    # entry); cleared by a compaction (Pi: usage before a compaction is not trusted).
    last_usage_tokens: int | None = None
    last_usage_entry: int | None = None
    pending: PendingRound | None = None
    # Engine adjustments of recorded decisions not yet reported to the model.
    host_notes: list[dict[str, Any]] = field(default_factory=list)
    # Digests of rule D terms (needles and discovery IDs) some send of this conversation
    # withheld. A record released again is then sent again (`draft`). Digests only: the
    # checkpoint never stores a withheld text.
    withheld_seen: set[str] = field(default_factory=set)

    # ------------------------------------------------------------------ views
    @property
    def first_kept_round_index(self) -> int | None:
        """The round of the oldest message still kept verbatim (None when there is none)."""
        return self.entries[0].round_index if self.entries else None

    @property
    def empty(self) -> bool:
        return not self.entries and self.summary is None

    def last_decision_round(self) -> int | None:
        for entry in reversed(self.entries):
            if entry.role == "assistant":
                return entry.round_index
        return None

    def conversation(
        self, withholding: Withholding | Iterable[str] = frozenset()
    ) -> list[Message]:
        """The committed messages (no system prompt, no summary), scrubbed with the current
        `withholding` (structured: a message that is not one JSON value is withheld whole
        when anything is withheld)."""
        return [Message(e.role, scrub_text(e.content, withholding)) for e in self.entries]

    def summary_text(self, withholding: Withholding | Iterable[str] = frozenset()) -> str | None:
        if self.summary is None:
            return None
        return scrub_text(self.summary, withholding, structured=False)

    def project(
        self, system_prompt: str, withholding: Withholding | Iterable[str] = frozenset()
    ) -> list[Message]:
        """`[system, (compaction summary)?, kept messages...]` as sent to the planner model."""
        out = [Message("system", system_prompt)]
        summary = self.summary_text(withholding)
        if summary is not None:
            out.append(CompactionSummaryMessage(summary).to_message())
        out.extend(self.conversation(withholding))
        return out

    def note_withheld(self, withholding: Withholding) -> None:
        """Remember (as digests) every term a send of this conversation withholds."""
        self.withheld_seen.update(_term_digest(term) for term in withholding.terms)

    def projected_usage_index(self) -> int | None:
        """`last_usage_entry` as an index of `project(...)`."""
        if self.last_usage_entry is None:
            return None
        return 1 + (self.summary is not None) + self.last_usage_entry

    # ------------------------------------------------------------------ round lifecycle
    def settle(self, decisions: Sequence[Any]) -> None:
        """Commit the pending round if the engine recorded a decision for it, else drop it.

        A recorded decision whose action or intent IDs differ from the model's own is noted
        for the next round results message (`host_adjusted_decisions`).
        """
        pending, self.pending = self.pending, None
        if pending is None:
            return
        round_index = pending.draft.round_index
        recorded = next(
            (d for d in reversed(decisions) if getattr(d, "round_index", None) == round_index),
            None,
        )
        if recorded is None:
            return  # not recorded: its results are sent again with the next round
        draft = pending.draft
        self.entries.append(TranscriptEntry("user", draft.user_content, round_index))
        self.entries.append(
            TranscriptEntry("assistant", pending.assistant_content, round_index)
        )
        for key, hashes in draft.item_hashes.items():
            self.value_hashes.pop(key, None)
            self.item_hashes.setdefault(key, set()).update(hashes)
        for key in draft.value_hashes:
            self.item_hashes.pop(key, None)
        self.value_hashes.update(draft.value_hashes)
        for key in draft.withdrawn:
            self.value_hashes.pop(key, None)
            self.item_hashes.pop(key, None)
        self.withheld_seen.difference_update(draft.resurfaced)
        del self.host_notes[:draft.notes_consumed]
        if pending.usage_tokens is not None and pending.usage_tokens > 0:
            self.last_usage_tokens = pending.usage_tokens
            self.last_usage_entry = len(self.entries) - 1
        action = str(getattr(recorded.action, "value", recorded.action))
        ids = tuple(item.id for item in recorded.intents)
        if (action, ids) != (pending.model_action, pending.model_intent_ids):
            self.host_notes.append({
                "round_index": round_index,
                "returned_action": pending.model_action,
                "returned_intent_ids": list(pending.model_intent_ids),
                "recorded_action": action,
                "recorded_intent_ids": list(ids),
            })

    def draft(
        self, payload: Mapping[str, Any], round_index: int, initial_content: str,
        withholding: Withholding | None = None,
    ) -> RoundDraft:
        """This round's user message. The first one is `initial_content`, the whole payload;
        later ones hold what is new or changed since the committed conversation.

        An item or value that matches a record released now but withheld at an earlier send
        (`withheld_seen`) is sent again: the copy the conversation holds reads `[withheld]`.
        """
        released = withholding.released if withholding is not None else frozenset()
        resurfaced_terms = frozenset(
            term for term in released if _term_digest(term) in self.withheld_seen
        )

        def resurfaces(value: Any) -> bool:
            return bool(resurfaced_terms) and _carries(
                value, Withholding(needles=resurfaced_terms)
            )

        item_add: dict[str, list[str]] = {}
        value_set: dict[str, str] = {}
        withdrawn: list[str] = []
        results: dict[str, Any] = {}
        first = self.empty
        for key, value in payload.items():
            if key in _SKIPPED_KEYS:
                continue
            if key in _CURRENT_KEYS:
                value_set[key] = _digest(value)
            elif key in _APPEND_ONLY_KEYS and isinstance(value, list):
                known = self.item_hashes.get(key, set())
                added: list[str] = []
                fresh = []
                for item in value:
                    digest = _digest(item)
                    if digest in added or (digest in known and not resurfaces(item)):
                        continue
                    added.append(digest)
                    fresh.append(item)
                if added or key not in self.item_hashes:
                    item_add[key] = added
                if fresh or key in self.value_hashes:
                    results[key] = fresh
            else:
                digest = _digest(value)
                if self.value_hashes.get(key) != digest or resurfaces(value):
                    value_set[key] = digest
                    results[key] = value
        resurfaced = sorted(_term_digest(term) for term in resurfaced_terms)
        if first:
            return RoundDraft(
                round_index, initial_content, item_add, value_set, [], 0, resurfaced
            )
        for key in sorted({*self.value_hashes, *self.item_hashes}):
            if key not in payload:
                withdrawn.append(key)
        update: dict[str, Any] = {
            "how_to_read": load_prompt(_UPDATE_PROMPT) + (
                "\nThe list rule above applies only to prior_summaries. Replace every other"
                " round_results field in full, including empty lists. Remove fields named"
                " in withdrawn_fields."
            ),
            "previous_round_index": self.last_decision_round(),
        }
        if self.host_notes:
            update["host_adjusted_decisions"] = [dict(note) for note in self.host_notes]
        update["round_results"] = results
        if withdrawn:
            update["withdrawn_fields"] = withdrawn
        for key in _CURRENT_KEYS:
            if key in payload:
                update[key] = payload[key]
        return RoundDraft(
            round_index, _json(update), item_add, value_set, withdrawn, len(self.host_notes),
            resurfaced,
        )

    def accept(
        self, draft: RoundDraft, content: str, *, usage_tokens: int | None,
        fallback_shape: tuple[str | None, tuple[str, ...]] = (None, ()),
    ) -> None:
        """Hold the round's user message and the model's decision until `settle`."""
        shape = _decision_shape(content) or fallback_shape
        self.pending = PendingRound(draft, content, shape[0], shape[1], usage_tokens)

    def apply_compaction(self, result: PiCompactionResult) -> None:
        """Replace the messages before `result.first_kept_index` with the summary."""
        cut = result.first_kept_index
        if not 0 <= cut <= len(self.entries):
            raise ValueError("compaction cut outside the conversation")
        self.entries = self.entries[cut:]
        self.summary = result.summary
        self.compaction_count += 1
        self.compacted_message_count += cut
        # Usage measured before the compaction no longer describes the context.
        self.last_usage_tokens = self.last_usage_entry = None

    # ------------------------------------------------------------------ serialization
    def to_dict(self) -> dict[str, Any]:
        return {
            "version": _STATE_VERSION,
            "entries": [entry.to_dict() for entry in self.entries],
            "summary": self.summary,
            "compaction_count": self.compaction_count,
            "compacted_message_count": self.compacted_message_count,
            "first_kept_round_index": self.first_kept_round_index,
            "item_hashes": {k: sorted(v) for k, v in sorted(self.item_hashes.items())},
            "value_hashes": dict(sorted(self.value_hashes.items())),
            "last_usage_tokens": self.last_usage_tokens,
            "last_usage_entry": self.last_usage_entry,
            "pending": None if self.pending is None else self.pending.to_dict(),
            "host_notes": [dict(note) for note in self.host_notes],
            "withheld_seen": sorted(self.withheld_seen),
        }

    @classmethod
    def from_dict(cls, data: Any) -> PiTranscriptState:
        """Rebuild a state; ValueError on any field outside its type."""
        if not isinstance(data, Mapping) or data.get("version") != _STATE_VERSION:
            raise ValueError("unsupported pi transcript state")
        try:
            state = cls(
                entries=[TranscriptEntry.from_dict(item) for item in data["entries"]],
                summary=data["summary"],
                compaction_count=data["compaction_count"],
                compacted_message_count=data["compacted_message_count"],
                item_hashes={str(k): {str(h) for h in v} for k, v in data["item_hashes"].items()},
                value_hashes={str(k): str(v) for k, v in data["value_hashes"].items()},
                last_usage_tokens=data["last_usage_tokens"],
                last_usage_entry=data["last_usage_entry"],
                pending=(
                    None if data["pending"] is None else PendingRound.from_dict(data["pending"])
                ),
                host_notes=[dict(note) for note in data["host_notes"]],
                withheld_seen={str(d) for d in data.get("withheld_seen", ())},
            )
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("invalid pi transcript state") from exc
        counts = (state.compaction_count, state.compacted_message_count)
        if (
            not (state.summary is None or isinstance(state.summary, str))
            or any(type(n) is not int or n < 0 for n in counts)
            or (state.last_usage_tokens is None) != (state.last_usage_entry is None)
            or (state.last_usage_entry is not None and (
                type(state.last_usage_entry) is not int
                or type(state.last_usage_tokens) is not int
                or not 0 <= state.last_usage_entry < len(state.entries)
                or state.entries[state.last_usage_entry].role != "assistant"
            ))
        ):
            raise ValueError("invalid pi transcript state")
        return state


# ----------------------------------------------------------------------------- planner registry
MAX_RUNS = 8


@dataclass(slots=True)
class _RunSlot:
    state: PiTranscriptState = field(default_factory=PiTranscriptState)
    # A replaced or evicted slot must never reuse a still-running round's identity.
    epoch: object = field(default_factory=object)
    history_sha256: str | None = None
    restored: bool = False
    engine_history_sha256: str | None = None


class PiRound:
    """One planning round of a pi_compaction run (`PlannerPiTranscripts.begin`).

    `messages` is what the round sends before its host briefs. `accept` holds the decision
    until the engine is seen to record it; a round that a later round superseded (abandoned
    at its deadline) changes nothing.
    """

    def __init__(
        self, owner: PlannerPiTranscripts, run_id: str, epoch: object, draft: RoundDraft,
        messages: list[Message], summary_requests: int = 0,
    ) -> None:
        self._owner = owner
        # Summary requests this round attempted (model steps charged to the round).
        self.summary_requests = summary_requests
        self._run_id = run_id
        self._epoch = epoch
        self.draft = draft
        self.messages = messages
        # True while the round sends only the first message (its whole payload): the planner's
        # reactive re-projection of messages[1] then still applies.
        self.initial_only = len(messages) == 2

    def accept(
        self, content: str, *, usage: Mapping[str, Any] | None,
        fallback_shape: tuple[str | None, tuple[str, ...]] = (None, ()),
    ) -> None:
        tokens = calculate_context_tokens(usage) if usage else 0
        with self._owner._lock:
            slot = self._owner._current(self._run_id, self._epoch)
            if slot is not None:
                slot.state.accept(
                    self.draft, content, usage_tokens=tokens or None,
                    fallback_shape=fallback_shape,
                )


class PlannerPiTranscripts:
    """The pi_compaction conversations one planner keeps, per run. Thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, _RunSlot] = {}  # least recently planned first

    def _current(self, run_id: str, epoch: object) -> _RunSlot | None:
        slot = self._runs.get(run_id)
        return slot if slot is not None and slot.epoch is epoch else None

    def _slot(self, run_id: str) -> _RunSlot:
        slot = self._runs.pop(run_id, None) or _RunSlot()
        self._runs[run_id] = slot
        for old in list(self._runs)[:-MAX_RUNS]:
            del self._runs[old]
        return slot

    def export(self, run_id: str) -> dict[str, Any] | None:
        """The run's state for a checkpoint, or None when the planner keeps none."""
        with self._lock:
            slot = self._runs.get(run_id)
            if slot is None:
                return None
            data = {
                **slot.state.to_dict(), "run_id": run_id, "policy_version": _POLICY_VERSION,
                "history_sha256": slot.history_sha256,
            }
            if slot.engine_history_sha256 is not None:
                data["engine_history_sha256"] = slot.engine_history_sha256
            return data

    def reset(self, run_id: str) -> None:
        """Forget an unrelated run before the first checkpoint or a restore attempt."""
        with self._lock:
            self._runs.pop(run_id, None)

    def restore(self, run_id: str, data: Mapping[str, Any]) -> None:
        """Replace the run's state with a checkpointed one (ValueError when invalid)."""
        state = PiTranscriptState.from_dict(data)
        if "policy_version" not in data:
            # Unbound legacy snapshots must start with a new full input.
            self.reset(run_id)
            return
        if data.get("run_id") != run_id or data["policy_version"] != _POLICY_VERSION:
            raise ValueError("pi transcript run or policy mismatch")
        digests = [data.get("history_sha256")]
        if "engine_history_sha256" in data:
            digests.append(data["engine_history_sha256"])
        for digest in digests:
            if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
                raise ValueError("invalid pi transcript history binding")
        if data.get("first_kept_round_index") != state.first_kept_round_index:
            raise ValueError("invalid pi transcript first round")
        _validate_transcript(state)
        with self._lock:
            slot = self._slot(run_id)
            slot.state = state
            slot.epoch = object()
            slot.history_sha256 = data["history_sha256"]
            slot.engine_history_sha256 = data.get("engine_history_sha256")
            slot.restored = True

    def state(self, run_id: str) -> PiTranscriptState | None:
        """The live state (tests and diagnostics)."""
        with self._lock:
            slot = self._runs.get(run_id)
            return None if slot is None else slot.state

    def begin(
        self,
        run_id: str,
        *,
        decisions: Sequence[Any],
        payload: Mapping[str, Any],
        round_index: int,
        system_prompt: str,
        initial_content: str,
        withholding: Withholding | Iterable[str],
        model: ModelClient,
        settings: PiCompactionSettings,
        extra_messages: Sequence[Message] = (),
        on_event: Callable[..., None] | None = None,
        on_usage: Callable[[Mapping[str, int]], None] | None = None,
        on_step: Callable[[], None] | None = None,
        max_summary_requests: int | None = None,
        client_over: Callable[[Sequence[Message]], bool] | None = None,
    ) -> PiRound:
        """Settle the previous round, draft this round's user message, compact when needed,
        and return the round.

        Compaction runs when the Pi estimate exceeds `context_window - reserve_tokens`, or
        when `client_over(request)` says the planner client's own preflight would refuse the
        request (its estimate over its input budget). It needs every summary request to fit
        `max_summary_requests` (the round's planner steps left for summaries; each request,
        accepted or not, is a step: `on_step`, and its usage goes to `on_usage`). A summary is
        kept only when the request it produces is smaller than the request it replaces.
        `extra_messages` are the round's host briefs (sent after the messages, counted).
        A compaction that is skipped, fails or does not help is reported (`on_event`); the
        round then continues uncompacted while the request passes both budget checks, and
        PiCompactionError is raised otherwise.
        """
        withholding = Withholding.of(withholding)
        with self._lock:
            slot = self._slot(run_id)
            if not _belongs(slot.state, decisions, slot):
                # A new run under a reused run ID (or a conversation of another run): start
                # again, so no earlier history is sent.
                slot.state = PiTranscriptState()
            slot.restored = False
            slot.engine_history_sha256 = None
            slot.history_sha256 = _history_digest(decisions)
            slot.epoch = object()
            epoch = slot.epoch
            state = slot.state
            state.settle(decisions)
            draft = state.draft(payload, round_index, initial_content, withholding)
            state.note_withheld(withholding)
            draft_message = Message("user", scrub_text(draft.user_content, withholding))
            projected = state.project(system_prompt, withholding)
            usage_index = state.projected_usage_index()
            usage_tokens = state.last_usage_tokens
            conversation = state.conversation(withholding)
            previous_summary = state.summary_text(withholding)
            compactions = state.compaction_count
        window = resolve_context_window(settings, model)
        request = [*projected, draft_message, *extra_messages]
        estimate = estimate_context_tokens(request, usage_tokens, usage_index)
        client_refuses = client_over is not None and client_over(request)
        refused = estimate.tokens > window or client_refuses
        if not refused and not should_compact(estimate.tokens, window, settings):
            return PiRound(self, run_id, epoch, draft, [*projected, draft_message])
        event = {
            "round_index": round_index, "tokens_before": estimate.tokens,
            "context_window": window, "reserve_tokens": settings.reserve_tokens,
            "client_preflight_over": client_refuses,
        }

        steps = 0

        def give_up(status: str, error: PiCompactionError | None = None, **details: Any) -> PiRound:
            if on_event is not None:
                if error is not None:
                    details["error"] = str(error)[:300]
                on_event(status=status, compaction_count=compactions, **event, **details)
            if refused:
                limit = "client input budget" if client_refuses else "context window"
                raise error or PiCompactionError(
                    f"{details['reason']}: the planner context exceeds the {limit}"
                )
            return PiRound(self, run_id, epoch, draft, [*projected, draft_message], steps)

        fixed = (projected[0], draft_message, *extra_messages)
        preparation = prepare_compaction(
            conversation, settings, previous_summary=previous_summary,
            tokens_before=estimate.tokens,
            fixed_tokens=sum(estimate_tokens(m) for m in fixed),
        )
        if preparation is None:
            return give_up(STATUS_SKIPPED, reason="nothing_to_compact")
        needed = summary_requests(preparation)
        if max_summary_requests is not None and needed > max_summary_requests:
            return give_up(STATUS_SKIPPED, reason="planner_step_budget")

        def on_attempt(usage: Mapping[str, int]) -> None:
            nonlocal steps
            steps += 1
            if on_step is not None:
                on_step()
            if on_usage is not None and usage:
                on_usage(usage)

        try:
            result = run_compaction(preparation, model, on_attempt=on_attempt)
        except PiCompactionError as exc:
            return give_up(STATUS_FAILED, exc)
        # Check the actual projected text before changing the transcript. Fewer UTF-16
        # units need not mean fewer bytes on the wire, and the old context can have a
        # provider usage estimate that is lower than a full character recount.
        summary = scrub_text(result.summary, withholding, structured=False)
        candidate = [
            projected[0], CompactionSummaryMessage(summary).to_message(),
            *conversation[result.first_kept_index:], draft_message, *extra_messages,
        ]
        before_full = sum(estimate_tokens(m) for m in request)
        after_full = sum(estimate_tokens(m) for m in candidate)
        failure = None
        if max(result.estimated_tokens_after, after_full) >= before_full:
            failure = "the summary does not reduce the planner context"
            event["reason"] = "summary_not_smaller"
        elif after_full > window:
            failure = "the summary exceeds the planner context window"
        elif client_over is not None and client_over(candidate):
            failure = "the summary exceeds the client input budget"
        if failure is not None:
            return give_up(STATUS_FAILED, PiCompactionError(failure),
                           estimated_tokens_after=after_full)
        with self._lock:
            current = self._current(run_id, epoch)
            if current is None:
                raise PiCompactionError("the round was superseded")
            current.state.apply_compaction(result)
            projected = current.state.project(system_prompt, withholding)
            compactions = current.state.compaction_count
            first_kept = current.state.first_kept_round_index
        if on_event is not None:
            on_event(
                status=STATUS_COMPACTED,
                estimated_tokens_after=after_full,
                first_kept_round=first_kept if first_kept is not None else round_index,
                compaction_count=compactions,
                is_split_turn=result.is_split_turn,
                summary_chars=len(result.summary),
                **event,
            )
        return PiRound(self, run_id, epoch, draft, [*projected, draft_message], steps)


def _history_digest(decisions: Sequence[Any]) -> str:
    """Match the engine checkpoint's canonical JSON of recorded decisions."""
    text = json.dumps(to_jsonable(decisions), ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_transcript(state: PiTranscriptState) -> None:
    """Only the first kept turn can lack a user message, after a split cut."""
    entries = state.entries
    if state.summary is None:
        if state.compaction_count or state.compacted_message_count:
            raise ValueError("missing pi transcript summary")
    elif not entries or not state.summary.strip() or not (
        0 < state.compaction_count <= state.compacted_message_count
    ):
        raise ValueError("disconnected pi transcript summary")
    previous = 0
    for i, entry in enumerate(entries):
        assistant = (i + state.compacted_message_count) % 2 == 1
        if assistant:
            if entry.role != "assistant" or (i and entry.round_index != previous):
                raise ValueError("unpaired pi transcript decision")
        elif entry.role != "user" or entry.round_index <= previous:
            raise ValueError("invalid pi transcript round order")
        previous = entry.round_index
    if entries and entries[-1].role != "assistant":
        raise ValueError("unfinished pi transcript turn")
    if state.pending and state.pending.draft.round_index <= previous:
        raise ValueError("duplicate pi transcript pending round")


def _belongs(
    state: PiTranscriptState, decisions: Sequence[Any], slot: _RunSlot | None = None,
) -> bool:
    """Verify the committed prefix before settling the one possible new decision."""
    if slot is None or slot.history_sha256 is None:
        return state.empty and state.pending is None
    rounds = [d.round_index for d in decisions]
    if any(a >= b for a, b in zip(rounds, rounds[1:], strict=False)):
        return False
    pending = state.pending
    recorded = pending is not None and bool(rounds) and rounds[-1] == pending.draft.round_index
    prefix = decisions[:-1] if recorded else decisions
    if slot.history_sha256 != _history_digest(prefix):
        return False
    if len(state.entries) + state.compacted_message_count > 2 * len(prefix):
        return False
    kept = [e.round_index for e in state.entries if e.role == "assistant"]
    if kept and kept != [d.round_index for d in prefix[-len(kept):]]:
        return False
    if slot.engine_history_sha256 is not None:
        return slot.engine_history_sha256 == _history_digest(decisions)
    if slot.restored and recorded and pending is not None:
        # A direct planner export (outside the engine checkpoint) has no proof of
        # an adjusted pending decision. Only an unchanged reply can be reattached.
        decision = decisions[-1]
        reply = _parsed_json(pending.assistant_content)
        return (
            isinstance(reply, dict) and reply.get("summary") == decision.summary
            and pending.model_action == decision.action.value
            and pending.model_intent_ids == tuple(item.id for item in decision.intents)
        )
    return True


__all__ = [
    "COMPACTION_SUMMARY_PREFIX",
    "COMPACTION_SUMMARY_SUFFIX",
    "EVENT_KIND",
    "FALLBACK_CONTEXT_WINDOW",
    "SUMMARIZATION_PROMPT",
    "SUMMARIZATION_SYSTEM_PROMPT",
    "TOOL_RESULT_MAX_CHARS",
    "TURN_PREFIX_SUMMARIZATION_PROMPT",
    "UPDATE_SUMMARIZATION_INSTRUCTIONS",
    "UPDATE_SUMMARIZATION_PROMPT",
    "CompactionPreparation",
    "CompactionSummaryMessage",
    "ContextUsageEstimate",
    "CutPointResult",
    "PiCompactionError",
    "PiCompactionResult",
    "PiCompactionSettings",
    "PiRound",
    "PiTranscriptState",
    "PlannerPiTranscripts",
    "TranscriptEntry",
    "Withholding",
    "calculate_context_tokens",
    "estimate_context_tokens",
    "estimate_tokens",
    "find_cut_point",
    "find_turn_start_index",
    "generate_summary",
    "generate_turn_prefix_summary",
    "get_summarization_failure",
    "prepare_compaction",
    "resolve_context_window",
    "run_compaction",
    "scrub_text",
    "serialize_conversation",
    "should_compact",
    "summary_message_text",
    "summary_requests",
    "to_llm_messages",
]
