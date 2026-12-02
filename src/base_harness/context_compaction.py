"""Deterministic projections for model input under a context budget."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, replace
from typing import Any

from base_harness.types import Message, ToolCall, ToolStatus

UNAMBIGUOUS_CONTEXT_LIMIT_CODES: frozenset[str] = frozenset(
    {"context_length_exceeded", "prompt_too_long", "input_too_long"}
)
_CONTEXT_LIMIT_MESSAGE = re.compile(
    r"\b(?:context_length_exceeded|maximum context length|context length exceeded|"
    r"exceeds the context window|prompt is too long|input is too long)\b",
    re.IGNORECASE,
)
_SUMMARY_HEADER = "[CONTEXT_COMPACTION_SUMMARY — non-authoritative harness metadata only]"
_TOOL_HEADER = re.compile(r"\[call_id=(\S+) status=([a-z_]+)\]")
_TOOL_BOUNDARY = re.compile(r"<<<UNTRUSTED_TOOL_OUTPUT ([A-Za-z0-9_-]+)>>>")
_SAFE_IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_TOOL_STATUSES = {status.value for status in ToolStatus} | {"denied"}
_DENIAL_STATUSES = {"blocked", "denied", "skipped", "invalid_args"}
_REASON_CODE = re.compile(
    r"(?:blocked by policy \[([A-Za-z0-9_.:-]{1,128})\]|"
    r"\[?(?:reason|denial)(?:_code)?\s*[:=]\s*([A-Za-z0-9_.:-]{1,128})(?=\]|\s|$)|"
    r"\[([A-Za-z0-9_.:-]{1,128})\])",
    re.IGNORECASE,
)
_SKIP_REASONS = {
    "Response hit the output limit; re-issue the call with complete arguments.": "truncated_output",
    "time budget exhausted; no more tool calls": "time_budget",
    "finding limit reached; no more tool calls are allowed for this run": "finding_limit",
    "tool call budget exhausted": "max_tool_calls",
    "You are repeating the same call; change approach or finish.": "repeated_call",
}


def is_context_limit_error_code(code: str | None) -> bool:
    return code is not None and code.strip().lower() in UNAMBIGUOUS_CONTEXT_LIMIT_CODES


def is_context_limit_error_message(message: str | None) -> bool:
    return message is not None and _CONTEXT_LIMIT_MESSAGE.search(message) is not None


def effective_output_reserve(
    context_window_tokens: int,
    *,
    context_output_reserve_tokens: int | None = None,
    max_output_tokens: int | None = None,
) -> int:
    explicit = max(
        (
            value
            for value in (context_output_reserve_tokens, max_output_tokens)
            if type(value) is int and value > 0
        ),
        default=0,
    )
    if explicit:
        return explicit
    if context_window_tokens <= 256:
        return max(1, context_window_tokens // 4)
    return min(4096, max(256, context_window_tokens // 4))


def input_token_budget(config: Any | None) -> int | None:
    window = getattr(config, "context_window_tokens", None)
    if window is None:
        return None
    if type(window) is not int or window <= 0:
        return 0
    reserve = effective_output_reserve(
        window,
        context_output_reserve_tokens=getattr(config, "context_output_reserve_tokens", None),
        max_output_tokens=getattr(config, "max_output_tokens", None),
    )
    return max(0, window - reserve)


def estimate_wire_tokens(byte_count: int) -> int:
    return 0 if byte_count <= 0 else (byte_count + 2) // 3


def estimate_tokens(text: str) -> int:
    return estimate_wire_tokens(len(text.encode("utf-8")))


def _json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def estimate_messages_tokens(
    messages: Sequence[Message],
    tools: Sequence[dict[str, Any]],
    *,
    extra_bytes: int = 0,
) -> int:
    total = extra_bytes + len(_json_text(list(tools)).encode("utf-8"))
    for message in messages:
        fields: dict[str, Any] = {"role": message.role, "content": message.content}
        if message.tool_calls:
            fields["tool_calls"] = [
                {
                    "id": call.id,
                    "type": "function",
                    "function": {
                        "name": call.name,
                        "arguments": call.raw_arguments or _json_text(call.arguments or {}),
                    },
                }
                for call in message.tool_calls
            ]
        if message.tool_call_id is not None:
            fields["tool_call_id"] = message.tool_call_id
        if message.name is not None:
            fields["name"] = message.name
        total += 12 + len(_json_text(fields).encode("utf-8"))
    return estimate_wire_tokens(total)


def estimate_client_input_tokens(
    model: Any, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
) -> int:
    estimate = getattr(model, "estimate_payload_bytes", None)
    if callable(estimate):
        byte_count = estimate(messages, tools)
        if isinstance(byte_count, int) and not isinstance(byte_count, bool):
            return estimate_wire_tokens(byte_count)
    return estimate_messages_tokens(messages, tools)


@dataclass(frozen=True, slots=True)
class CompactionResult:
    messages: tuple[Message, ...]
    compacted: bool
    mode: str
    strategy: str
    before_chars: int
    after_chars: int
    before_tokens_est: int
    after_tokens_est: int
    dropped_turns: int
    truncated_tool_results: int
    fits_budget: bool

    def diagnostic_fields(self) -> dict[str, Any]:
        if not self.compacted:
            return {}
        return {
            **_diagnostic_sizes(self),
            "compaction_dropped_turns": self.dropped_turns,
            "compaction_truncated_tools": self.truncated_tool_results,
        }


@dataclass(frozen=True, slots=True)
class PayloadCompactionResult:
    payload: dict[str, Any]
    serialized: str
    compacted: bool
    mode: str
    strategy: str
    before_chars: int
    after_chars: int
    before_tokens_est: int
    after_tokens_est: int
    omitted_items: int
    fits_budget: bool

    def diagnostic_fields(self) -> dict[str, Any]:
        if not self.compacted:
            return {}
        return {**_diagnostic_sizes(self), "compaction_omitted_items": self.omitted_items}


def _diagnostic_sizes(result: CompactionResult | PayloadCompactionResult) -> dict[str, Any]:
    return {
        "context_compacted": True,
        "compaction_mode": result.mode,
        "compaction_strategy": result.strategy,
        "compaction_before_chars": result.before_chars,
        "compaction_after_chars": result.after_chars,
        "compaction_before_tokens_est": result.before_tokens_est,
        "compaction_after_tokens_est": result.after_tokens_est,
    }


def _fits(tokens: int, target: int | None) -> bool:
    return target is None or tokens <= target


def _needs_compaction(tokens: int, target: int | None, mode: str, original_tokens: int) -> bool:
    return not _fits(tokens, target) or (mode == "reactive" and tokens >= original_tokens)


def _complete_turns(messages: tuple[Message, ...]) -> list[range]:
    """Identify complete assistant/result groups with unambiguous ownership."""
    calls = Counter(call.id for message in messages for call in message.tool_calls)
    results = Counter(message.tool_call_id for message in messages if message.role == "tool")
    turns = []
    for index, message in enumerate(messages):
        if message.role != "assistant":
            continue
        ids = {call.id for call in message.tool_calls}
        end = index + 1 + len(message.tool_calls)
        following_ids = {
            result.tool_call_id for result in messages[index + 1 : end] if result.role == "tool"
        }
        if ids == following_ids and all(calls[call_id] == results[call_id] == 1 for call_id in ids):
            turns.append(range(index, end))
    return turns


def _tool_header(message: Message) -> tuple[str | None, str]:
    header, _, remainder = message.content.partition("\n")
    match = _TOOL_HEADER.fullmatch(header)
    if match and match[1] == message.tool_call_id and match[2] in _TOOL_STATUSES:
        return match[2], remainder
    return None, ""


def _tool_output(message: Message) -> tuple[str, str, str] | None:
    """Split a harness tool result into its envelope and untrusted body."""
    status, remainder = _tool_header(message)
    if status not in {"ok", "error"}:
        return None
    offset = len(message.content) - len(remainder)
    opening, _, tail = remainder.partition("\n")
    if opening.startswith("[warning: ") and opening.endswith("]"):
        offset += len(opening) + 1
        opening, _, tail = tail.partition("\n")
    match = _TOOL_BOUNDARY.fullmatch(opening)
    if match is None:
        return None
    closing = f"\n<<<END_UNTRUSTED_TOOL_OUTPUT {match[1]}>>>"
    if not tail.endswith(closing):
        return None
    return message.content[: offset + len(opening) + 1], tail[: -len(closing)], closing


def _truncate_text(text: str, cap: int) -> str:
    if len(text) <= cap:
        return text
    # Reserve space for the longest possible omission marker for this body.
    marker = f"\n[compacted: omitted {len(text)} chars]"
    kept = max(0, cap - len(marker))
    return text[:kept] + f"\n[compacted: omitted {len(text) - kept} chars]"


def _condense_tools(
    messages: tuple[Message, ...], tool_ids: set[str], cap: int
) -> tuple[tuple[Message, ...], int]:
    condensed = []
    truncated = 0
    for message in messages:
        if message.role == "tool" and message.tool_call_id in tool_ids:
            output = _tool_output(message)
            if output is not None:
                prefix, body, suffix = output
                if (short := _truncate_text(body, cap)) != body:
                    message = replace(message, content=prefix + short + suffix)
                    truncated += 1
        condensed.append(message)
    return tuple(condensed), truncated


def _tool_ids(messages: tuple[Message, ...], turns: Sequence[range]) -> set[str]:
    return {call.id for turn in turns for call in messages[turn.start].tool_calls}


def _tool_metadata(call: ToolCall, result: Message) -> dict[str, Any]:
    meta: dict[str, Any] = {"omitted_chars": len(result.content)}
    if _SAFE_IDENTIFIER.fullmatch(call.name):
        meta["tool"] = call.name
    if _SAFE_IDENTIFIER.fullmatch(call.id):
        meta["call_id"] = call.id
    status, remainder = _tool_header(result)
    if status is not None:
        meta["status"] = status
    if status in _DENIAL_STATUSES:
        # Invalid argument messages can echo supplied values. Only copy a structured code.
        line = remainder.partition("\n")[0]
        if match := _REASON_CODE.match(line):
            meta["reason_code"] = match[1] or match[2] or match[3]
        elif status == "skipped" and line in _SKIP_REASONS:
            meta["reason_code"] = _SKIP_REASONS[line]
        elif status in {"blocked", "denied", "skipped"} and _SAFE_IDENTIFIER.fullmatch(line):
            meta["reason_code"] = line
        else:
            meta["reason_code"] = status
    return meta


def _roll_up(messages: tuple[Message, ...], turns: Sequence[range]) -> tuple[Message, ...]:
    rows = []
    removed: set[int] = set()
    for number, turn in enumerate(turns, start=1):
        results = {messages[index].tool_call_id: messages[index] for index in turn[1:]}
        rows.append(
            _json_text(
                {
                    "turn": number,
                    "omitted_chars": sum(len(messages[index].content) for index in turn),
                    "tools": [
                        _tool_metadata(call, results[call.id])
                        for call in messages[turn.start].tool_calls
                    ],
                }
            )
        )
        removed.update(turn)
    summary = Message("user", "\n".join([_SUMMARY_HEADER, *rows]))
    compacted = []
    for index, message in enumerate(messages):
        if index == turns[0].start:
            compacted.append(summary)
        if index not in removed:
            compacted.append(message)
    return tuple(compacted)


def compact_messages(
    messages: Sequence[Message],
    tools: Sequence[dict[str, Any]],
    *,
    target_tokens: int | None,
    aggressive: bool = False,
    mode: str = "proactive",
    model: Any | None = None,
) -> CompactionResult:
    original = tuple(messages)
    before_chars = sum(len(message.content) for message in original)
    before_tokens = estimate_client_input_tokens(model, original, tools)
    result = CompactionResult(
        original,
        False,
        "none",
        "none",
        before_chars,
        before_chars,
        before_tokens,
        before_tokens,
        0,
        0,
        _fits(before_tokens, target_tokens),
    )

    def needs_compaction() -> bool:
        return _needs_compaction(result.after_tokens_est, target_tokens, mode, before_tokens)

    def consider(
        candidate: tuple[Message, ...], strategy: str, *, dropped: int = 0, truncated: int = 0
    ) -> None:
        nonlocal result
        chars = sum(len(message.content) for message in candidate)
        if chars >= result.after_chars:
            return
        tokens = estimate_client_input_tokens(model, candidate, tools)
        if tokens > result.after_tokens_est:
            return
        result = replace(
            result,
            messages=candidate,
            compacted=True,
            mode=mode,
            strategy=strategy,
            after_chars=chars,
            after_tokens_est=tokens,
            dropped_turns=dropped,
            truncated_tool_results=truncated,
            fits_budget=_fits(tokens, target_tokens),
        )

    if not needs_compaction():
        return result
    keep = 1 if aggressive else 2
    turns = _complete_turns(original)
    historical, recent = turns[:-keep], turns[-keep:]
    if historical:
        condensed, truncated = _condense_tools(
            original, _tool_ids(original, historical), 768 if aggressive else 2048
        )
        if truncated:
            consider(condensed, "tool_condense", truncated=truncated)
        if needs_compaction():
            consider(_roll_up(original, historical), "turn_rollup", dropped=len(historical))
    if needs_compaction() and recent:
        trimmed, truncated = _condense_tools(
            result.messages, _tool_ids(original, recent), 96 if aggressive else 192
        )
        if truncated:
            consider(
                trimmed,
                "aggressive_trim",
                dropped=result.dropped_turns,
                truncated=result.truncated_tool_results + truncated,
            )
    return result


_HISTORY = ("prior_summaries", "prior_decisions")
_HISTORICAL_PROSE = {"error", "final_text", "preview", "rationale", "summary", "text"}
_HISTORY_METADATA = {
    "id",
    "intent_id",
    "intent_ids",
    "worker_run_id",
    "round_index",
    "action",
    "status",
    "stop_reason",
    "reason_code",
    "denial_code",
    "target",
    "steps",
    "tool_calls",
    "progressed",
    "tool_error_count",
    "evidence",
    "evidence_ids",
    "evidence_call_ids",
    "evidence_refs",
    "transaction_id",
    "transaction_ids",
    "permission_denials",
    "denied_permissions",
    "permission_requests",
    "permission_intents",
    "findings",
    "required_work",
    "required_work_status",
    "required_work_clean",
    "non_ok_call_ids",
    "incomplete_work",
    "proposed_outcome",
    "observed_js_captures",
    "bola_read_verifications",
    "bola_post_verifications",
    "bola_inventory_secret_blocked",
    "bola_inventory_partial_count",
}
_ACTIVITY_METADATA = {"call_id", "tool_name", "status", "reason_code", "denial_code", "target"}
_AUXILIARY_LISTS = {
    "assets": "assets_omitted_count",
    "discovered_assets": "discovered_assets_omitted_count",
    "input_candidates": "input_candidate_omitted_count",
    "bola_candidates": "bola_candidate_omitted_count",
    "bola_inventory_gaps": "bola_inventory_gap_omitted_count",
}
_FINDING_PROSE = {
    "rationale",
    "remediation",
    "confirmed_impact",
    "potential_impact",
}


def _historical_indices(entries: list[Any]) -> range | list[int]:
    rounds = [
        entry["round_index"]
        for entry in entries
        if isinstance(entry, dict) and type(entry.get("round_index")) is int
    ]
    if not rounds:
        return range(max(0, len(entries) - 1))
    latest = max(rounds)
    return [
        index
        for index, entry in enumerate(entries[:-1])
        if not isinstance(entry, dict) or entry.get("round_index") != latest
    ]


def _trim_fields(record: dict[str, Any], fields: set[str], cap: int) -> None:
    for key in fields & record.keys():
        if isinstance(record[key], str):
            record[key] = _truncate_text(record[key], cap)


def _trim_history(payload: dict[str, Any], cap: int) -> None:
    for key in _HISTORY:
        entries = payload.get(key)
        if not isinstance(entries, list):
            continue
        for index in _historical_indices(entries):
            entry = entries[index]
            if not isinstance(entry, dict):
                continue
            _trim_fields(entry, _HISTORICAL_PROSE, cap)
            for activity in entry.get("tool_activities") or ():
                if isinstance(activity, dict) and activity.get("status") not in _DENIAL_STATUSES:
                    _trim_fields(activity, {"preview"}, cap)


def _history_metadata(entry: dict[str, Any]) -> dict[str, Any]:
    projected = {key: value for key, value in entry.items() if key in _HISTORY_METADATA}
    evidence = entry.get("evidence_ids", entry.get("evidence"))
    if isinstance(evidence, list):
        projected["evidence_count"] = len(evidence)
    activities = []
    for activity in entry.get("tool_activities") or ():
        if not isinstance(activity, dict):
            continue
        keep = _ACTIVITY_METADATA
        if activity.get("status") in _DENIAL_STATUSES:
            keep = keep | {"preview", "reason", "rule"}
        activities.append({key: value for key, value in activity.items() if key in keep})
    if activities:
        projected["tool_activities"] = activities
    return projected


def _add_omissions(payload: dict[str, Any], key: str, count: int) -> None:
    previous = payload.get(key, 0)
    payload[key] = (previous if type(previous) is int and previous >= 0 else 0) + count


def _project_history(payload: dict[str, Any], list_cap: int) -> int:
    omitted = 0
    for key in _HISTORY:
        entries = payload.get(key)
        if not isinstance(entries, list):
            continue
        folded = 0
        for index in _historical_indices(entries):
            entry = entries[index]
            if isinstance(entry, dict):
                projected = _history_metadata(entry)
                if len(_json_text(projected)) < len(_json_text(entry)):
                    entries[index] = projected
                    folded += 1
        if folded:
            _add_omissions(payload, f"{key}_omitted_count", folded)
            omitted += folded
    for key, count_key in _AUXILIARY_LISTS.items():
        entries = payload.get(key)
        if isinstance(entries, list) and len(entries) > list_cap:
            count = len(entries) - list_cap
            payload[key] = entries[:list_cap]
            _add_omissions(payload, count_key, count)
            omitted += count
    return omitted


def _trim_optional_prose(payload: dict[str, Any]) -> None:
    _trim_history(payload, 96)
    for finding in payload.get("findings") or ():
        if isinstance(finding, dict):
            _trim_fields(finding, _FINDING_PROSE, 256)


def _compact_payload(
    payload: Mapping[str, Any],
    *,
    target_tokens: int | None,
    fixed_tokens: int,
    aggressive: bool,
    mode: str,
) -> PayloadCompactionResult:
    original = deepcopy(dict(payload))
    serialized = _json_text(original)
    before_chars = len(serialized)
    before_tokens = estimate_tokens(serialized)
    result = PayloadCompactionResult(
        original,
        serialized,
        False,
        "none",
        "none",
        before_chars,
        before_chars,
        before_tokens,
        before_tokens,
        0,
        _fits(fixed_tokens + before_tokens, target_tokens),
    )

    def needs_compaction() -> bool:
        return _needs_compaction(
            fixed_tokens + result.after_tokens_est,
            target_tokens,
            mode,
            fixed_tokens + before_tokens,
        )

    def consider(candidate: dict[str, Any], strategy: str, *, omitted: int = 0) -> None:
        nonlocal result
        text = _json_text(candidate)
        tokens = estimate_tokens(text)
        if len(text) >= result.after_chars or tokens > result.after_tokens_est:
            return
        result = replace(
            result,
            payload=candidate,
            serialized=text,
            compacted=True,
            mode=mode,
            strategy=strategy,
            after_chars=len(text),
            after_tokens_est=tokens,
            omitted_items=omitted,
            fits_budget=_fits(fixed_tokens + tokens, target_tokens),
        )

    if needs_compaction():
        candidate = deepcopy(result.payload)
        _trim_history(candidate, 256 if aggressive else 768)
        consider(candidate, "tool_condense")
    if needs_compaction():
        candidate = deepcopy(result.payload)
        omitted = _project_history(candidate, 6 if aggressive else 12)
        consider(candidate, "turn_rollup", omitted=omitted)
    if aggressive and needs_compaction():
        candidate = deepcopy(result.payload)
        _trim_optional_prose(candidate)
        consider(candidate, "aggressive_trim", omitted=result.omitted_items)
    return result


def compact_planner_payload(
    payload: Mapping[str, Any],
    *,
    target_tokens: int | None,
    system_tokens: int = 0,
    tool_tokens: int = 0,
    aggressive: bool = False,
    mode: str = "proactive",
) -> PayloadCompactionResult:
    return _compact_payload(
        payload,
        target_tokens=target_tokens,
        fixed_tokens=system_tokens + tool_tokens,
        aggressive=aggressive,
        mode=mode,
    )


def compact_finalize_payload(
    payload: Mapping[str, Any],
    *,
    target_tokens: int | None,
    system_tokens: int = 0,
    aggressive: bool = False,
    mode: str = "proactive",
) -> PayloadCompactionResult:
    return _compact_payload(
        payload,
        target_tokens=target_tokens,
        fixed_tokens=system_tokens,
        aggressive=aggressive,
        mode=mode,
    )
