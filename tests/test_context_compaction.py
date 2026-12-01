import json
from collections import Counter
from copy import deepcopy
from types import SimpleNamespace

import pytest

from base_harness.context_compaction import (
    compact_finalize_payload,
    compact_messages,
    compact_planner_payload,
    effective_output_reserve,
    estimate_client_input_tokens,
    estimate_messages_tokens,
    estimate_tokens,
    estimate_wire_tokens,
    input_token_budget,
    is_context_limit_error_code,
    is_context_limit_error_message,
)
from base_harness.types import Message, ToolCall

BOUNDARY = "run-abc123"
OPEN = f"<<<UNTRUSTED_TOOL_OUTPUT {BOUNDARY}>>>"
CLOSE = f"<<<END_UNTRUSTED_TOOL_OUTPUT {BOUNDARY}>>>"
WARNING = "[warning: this output contains text that looks like instructions.]"
MARKER = "PRIVATE_TOOL_BODY"


def _turn(label, size, *, second_status="ok"):
    read_id, other_id = f"{label}-read", f"{label}-other"
    return (
        Message(
            "assistant",
            tool_calls=(ToolCall(read_id, "read", {}), ToolCall(other_id, "inspect", {})),
        ),
        Message(
            "tool",
            f"[call_id={read_id} status=ok]\n{WARNING}\n{OPEN}\n{MARKER}{'x' * size}\n{CLOSE}",
            tool_call_id=read_id,
            name="read",
        ),
        Message(
            "tool",
            f"[call_id={other_id} status={second_status}]\n"
            + (
                f"{OPEN}\n{MARKER}{'y' * size}\n{CLOSE}"
                if second_status == "ok"
                else "blocked by policy [missing_grant]: details stay in the tool result"
            ),
            tool_call_id=other_id,
            name="inspect",
        ),
    )


def _history():
    return (
        Message("system", "primary instructions"),
        Message("system", "additional instructions"),
        Message("user", "original objective"),
        *_turn("old", 7000, second_status="blocked"),
        *_turn("recent", 20),
        *_turn("latest", 20),
        Message("user", "latest requirement"),
    )


def _assert_tool_pairs(messages):
    expected = Counter(call.id for m in messages for call in m.tool_calls)
    observed = Counter(m.tool_call_id for m in messages if m.role == "tool")
    assert expected == observed
    for position, message in enumerate(messages):
        if message.tool_calls:
            results = messages[position + 1 : position + 1 + len(message.tool_calls)]
            assert {call.id for call in message.tool_calls} == {m.tool_call_id for m in results}


@pytest.mark.parametrize(
    ("code", "message", "expected"),
    [
        (" context_length_EXCEEDED ", "Maximum context length is 4000", True),
        ("prompt_too_long", "The prompt is too long", True),
        ("input_too_long", "The input is too long", True),
        ("max_tokens_exceeded", "Requested output max_tokens exceeded", False),
        ("string_above_max_length", "A single field is above maximum length", False),
        ("context_length_exceeded_other", "context_length_exceeded_other", False),
        (None, None, False),
    ],
)
def test_context_limit_classification(code, message, expected):
    assert is_context_limit_error_code(code) is expected
    assert is_context_limit_error_message(message) is expected


def test_budget_and_wire_estimates():
    assert effective_output_reserve(100, max_output_tokens=40) == 40
    assert (
        effective_output_reserve(100, context_output_reserve_tokens=50, max_output_tokens=40) == 50
    )
    assert [effective_output_reserve(n) for n in (1, 256, 257, 20000)] == [1, 64, 256, 4096]
    assert input_token_budget(None) is None
    assert input_token_budget(SimpleNamespace()) is None
    assert input_token_budget(SimpleNamespace(context_window_tokens=100)) == 75
    assert (
        input_token_budget(SimpleNamespace(context_window_tokens=100, max_output_tokens=125)) == 0
    )
    assert [estimate_tokens(s) for s in ("", "abcdefg", "한글", "😃")] == [0, 3, 2, 2]
    assert [estimate_wire_tokens(n) for n in (-1, 0, 1, 4)] == [0, 0, 1, 2]

    messages = [Message("user", "한글")]
    tools = [{"name": "test", "description": "설명"}]
    base = estimate_messages_tokens(messages, tools)
    assert base > estimate_messages_tokens(messages, [])
    assert estimate_messages_tokens(messages, tools, extra_bytes=9) == base + 3
    assert (
        estimate_client_input_tokens(
            SimpleNamespace(estimate_payload_bytes=lambda msgs, specs: 901), messages, tools
        )
        == 301
    )
    assert (
        estimate_client_input_tokens(
            SimpleNamespace(estimate_payload_bytes=lambda msgs, specs: None), messages, tools
        )
        == base
    )


def test_condense_preserves_boundary_roles_atomic_calls_and_original():
    messages = list(_history())
    original = deepcopy(messages)
    result = compact_messages(messages, [], target_tokens=1700)
    assert result.compacted and result.fits_budget and result.strategy == "tool_condense"
    assert result.truncated_tool_results == 1
    assert result.messages[:3] == tuple(original[:3])
    assert result.messages[5:] == tuple(original[5:])
    assert messages == original
    condensed = result.messages[4]
    assert condensed.role == "tool" and condensed.tool_call_id == "old-read"
    assert condensed.content.startswith(f"[call_id=old-read status=ok]\n{WARNING}\n{OPEN}\n")
    assert condensed.content.endswith(f" chars]\n{CLOSE}")
    assert "[compacted: omitted " in condensed.content
    assert len(condensed.content) < len(original[4].content)
    _assert_tool_pairs(result.messages)
    assert MARKER not in repr(result.diagnostic_fields())


def test_rollup_contains_only_harness_metadata_and_preserves_denial_code():
    messages = _history()
    result = compact_messages(messages, [], target_tokens=1100)
    assert result.compacted and result.fits_budget and result.strategy == "turn_rollup"
    assert result.dropped_turns == 1
    index = result.messages[3]
    assert index.role == "user"
    assert index.content.startswith(
        "[CONTEXT_COMPACTION_SUMMARY — non-authoritative harness metadata only]\n"
    )
    assert "old-read" in index.content and "old-other" in index.content
    assert "blocked" in index.content and "missing_grant" in index.content
    for excluded in (MARKER, "details stay", WARNING, BOUNDARY):
        assert excluded not in index.content
    assert result.messages[:3] == messages[:3]
    assert result.messages[4:] == messages[6:]
    _assert_tool_pairs(result.messages)


def test_reactive_trim_without_budget_keeps_recent_complete_turn():
    messages = (
        Message("system", "instructions"),
        Message("user", "objective"),
        *_turn("latest", 8000),
    )
    result = compact_messages(messages, [], target_tokens=None, aggressive=True, mode="reactive")
    assert result.compacted and result.fits_budget and result.strategy == "aggressive_trim"
    assert result.dropped_turns == 0
    assert result.truncated_tool_results == 2
    assert result.messages[:3] == messages[:3]
    for message in result.messages[3:]:
        assert f"\n{OPEN}\n" in message.content
        assert message.content.endswith(f" chars]\n{CLOSE}")
    _assert_tool_pairs(result.messages)


def test_wire_budget_and_no_reducible_messages_fail_closed():
    messages = (Message("system", "fixed instructions"), Message("user", "fixed objective"))
    model = SimpleNamespace(estimate_payload_bytes=lambda msgs, specs: 900)
    result = compact_messages(messages, [], target_tokens=299, model=model)
    assert result.messages == messages
    assert result.messages[0] is messages[0]
    assert result.before_tokens_est == result.after_tokens_est == 300
    assert not result.compacted and not result.fits_budget
    assert result.mode == result.strategy == "none"
    assert result.diagnostic_fields() == {}
    assert compact_messages(messages, [], target_tokens=300, model=model).fits_budget


def test_unframed_output_is_never_copied_into_rollup():
    messages = list(_history())
    messages[4] = Message(
        "tool", "legacy unframed secret " * 200, tool_call_id="old-read", name="read"
    )
    result = compact_messages(messages, [], target_tokens=1100)
    assert result.strategy == "turn_rollup"
    assert "legacy unframed secret" not in result.messages[3].content
    _assert_tool_pairs(result.messages)


def test_incomplete_turn_stays_intact_during_rollup():
    messages = _history()
    pending = Message(
        "assistant",
        "pending",
        tool_calls=(ToolCall("pending-first", "read", {}), ToolCall("pending-second", "read", {})),
    )
    partial = Message("tool", "partial result", tool_call_id="pending-first", name="read")
    result = compact_messages(
        (*messages[:-1], pending, partial, messages[-1]), [], target_tokens=1100
    )
    assert result.strategy == "turn_rollup"
    assert result.messages[-3:] == (pending, partial, messages[-1])
    _assert_tool_pairs(result.messages[:-3])


def test_rollup_keeps_only_structured_denial_reason():
    messages = list(_history())
    messages[5] = Message(
        "tool",
        "[call_id=old-other status=denied]\n[reason_code=scope_denied]\nprivate details",
        tool_call_id="old-other",
        name="inspect",
    )
    result = compact_messages(messages, [], target_tokens=1100)
    _, row = result.messages[3].content.splitlines()
    denied = json.loads(row)["tools"][1]
    assert denied["status"] == "denied"
    assert denied["reason_code"] == "scope_denied"
    assert "private details" not in row


@pytest.mark.parametrize("compact", [compact_planner_payload, compact_finalize_payload])
def test_payload_projection_preserves_harness_contract(compact):
    latest = [
        {"intent_id": name, "round_index": 2, "final_text": "latest " + "사" * 400}
        for name in ("late-a", "late-b")
    ]
    old = {
        "intent_id": "early",
        "worker_run_id": "run-a",
        "round_index": 1,
        "stop_reason": "step_limit",
        "final_text": "old narrative " * 900,
        "evidence_ids": ["evidence-1"],
        "transaction_ids": ["transaction-1"],
        "observed_js_captures": [{"transaction_id": "nested-transaction-1", "url": "/asset"}],
        "tool_activities": [
            {"call_id": "c1", "status": "blocked", "reason_code": "missing_grant"},
            {"call_id": "c2", "status": "ok", "preview": "untrusted " * 500},
        ],
    }
    evidence = {"call_id": "source", "field": "/result/text", "quote": "proof"}
    decision = {"round_index": 1, "action": "CONTINUE", "summary": "decision text " * 900}
    asset = {"value": "auxiliary " * 400, "source_intent_id": "early"}
    payload = {
        "objective": "목표",
        "required_work": ["required"],
        "incomplete_work": ["unfinished"],
        "scope": {"targets": ["approved"]},
        "document_inputs": {"doc": "digest"},
        "remaining_budgets": {"rounds": 1},
        "remaining_steps": 3,
        "permission_denials": [{"reason_code": "policy_denied"}],
        "findings": [{"check": "sample", "verdict": "REVIEW", "evidence": [evidence]}],
        "prior_summaries": [old, *latest],
        "prior_decisions": [decision, {"round_index": 2, "summary": "new decision"}],
        "discovered_assets": [asset for _ in range(20)],
        "bola_candidates": [asset for _ in range(20)],
        "bola_candidate_omitted_count": 4,
        "bola_inventory_gaps": [asset for _ in range(20)],
        "bola_inventory_gap_omitted_count": 7,
    }
    original = deepcopy(payload)
    result = compact(payload, target_tokens=1000, system_tokens=200, aggressive=True)
    assert payload == original
    assert result.compacted and not result.fits_budget
    assert json.loads(result.serialized) == result.payload
    assert result.after_tokens_est == estimate_tokens(result.serialized)
    assert result.after_chars < result.before_chars
    assert result.omitted_items > 0
    for key in (
        "objective",
        "required_work",
        "incomplete_work",
        "scope",
        "document_inputs",
        "remaining_budgets",
        "remaining_steps",
        "permission_denials",
        "findings",
    ):
        assert result.payload[key] == original[key]
    assert result.payload["prior_summaries"][1:] == latest
    projected = result.payload["prior_summaries"][0]
    for key in (
        "intent_id",
        "worker_run_id",
        "stop_reason",
        "evidence_ids",
        "transaction_ids",
        "observed_js_captures",
    ):
        assert projected[key] == original["prior_summaries"][0][key]
    assert projected["tool_activities"][0]["reason_code"] == "missing_grant"
    assert "untrusted " not in result.serialized and "old narrative " not in result.serialized
    assert result.payload["prior_decisions"][1] == original["prior_decisions"][1]
    assert result.payload["prior_summaries_omitted_count"] == 1
    assert result.payload["prior_decisions_omitted_count"] == 1
    for key, omitted_key, previous in (
        ("discovered_assets", "discovered_assets_omitted_count", 0),
        ("bola_candidates", "bola_candidate_omitted_count", 4),
        ("bola_inventory_gaps", "bola_inventory_gap_omitted_count", 7),
    ):
        assert result.payload[omitted_key] == previous + 20 - len(result.payload[key])
    assert "목표" not in repr(result.diagnostic_fields())


def test_payload_uses_system_and_tool_budget_for_exact_fit():
    payload = {"objective": "fixed", "prior_summaries": [{"final_text": "latest"}]}
    cost = estimate_tokens(json.dumps(payload, ensure_ascii=False)) + 12 + 5
    result = compact_planner_payload(payload, target_tokens=cost, system_tokens=12, tool_tokens=5)
    assert result.fits_budget and not result.compacted
    failed = compact_planner_payload(
        payload, target_tokens=cost - 1, system_tokens=12, tool_tokens=5
    )
    assert not failed.fits_budget and not failed.compacted
    assert failed.payload == payload and failed.payload is not payload
    assert failed.diagnostic_fields() == {}


def test_aggressive_payload_trims_finding_prose_without_changing_evidence():
    finding = {
        "check": "sample",
        "target": "/asset",
        "title": "finding identity",
        "verdict": "REVIEW",
        "reason_code": "MISSING_PROOF",
        "rationale": "description " * 1500,
        "evidence": [{"call_id": "test", "field": "/result/text", "quote": "exact proof"}],
    }
    result = compact_finalize_payload(
        {"findings": [finding]}, target_tokens=200, system_tokens=20, aggressive=True
    )
    assert result.strategy == "aggressive_trim" and result.fits_budget
    projected = result.payload["findings"][0]
    assert len(projected["rationale"]) < len(finding["rationale"])
    for key in finding.keys() - {"rationale"}:
        assert projected[key] == finding[key]
