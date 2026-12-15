"""Tests for NORMA v0.4.3 (message-count) and Strix e458d8a (8K-token) compaction modes."""

from __future__ import annotations

from base_harness.planner.pi_compaction import (
    PiCompactionSettings,
    find_cut_point_by_messages,
    prepare_compaction,
)
from base_harness.types import (
    CONTEXT_MODE_NORMA_COMPACTION,
    CONTEXT_MODE_STRIX_COMPACTION,
    CONTEXT_MODES,
    Message,
)


def test_context_modes_registered() -> None:
    assert CONTEXT_MODE_NORMA_COMPACTION in CONTEXT_MODES
    assert CONTEXT_MODE_STRIX_COMPACTION in CONTEXT_MODES


def test_norma_settings_and_message_count_cut_point() -> None:
    settings = PiCompactionSettings.from_config(None, context_mode=CONTEXT_MODE_NORMA_COMPACTION)
    assert settings.keep_recent_messages == 8

    # 12 alternating user/assistant messages -> keep last 8 (indices 4..11), summarize 0..3
    messages = [
        Message("user" if i % 2 == 0 else "assistant", f"msg-{i} " + "x" * 40)
        for i in range(12)
    ]
    cut = find_cut_point_by_messages(messages, 0, len(messages), 8)
    assert cut.first_kept_index == 4
    assert not cut.is_split_turn

    prep = prepare_compaction(messages, settings)
    assert prep is not None
    assert len(prep.messages_to_summarize) == 4
    assert prep.first_kept_index == 4


def test_norma_short_history_skips_compaction() -> None:
    settings = PiCompactionSettings.from_config(None, context_mode=CONTEXT_MODE_NORMA_COMPACTION)
    messages = [Message("user" if i % 2 == 0 else "assistant", f"m{i}") for i in range(6)]
    assert prepare_compaction(messages, settings) is None


def test_strix_settings_default_8k_tokens() -> None:
    settings = PiCompactionSettings.from_config(None, context_mode=CONTEXT_MODE_STRIX_COMPACTION)
    assert settings.keep_recent_messages is None
    assert settings.keep_recent_tokens == 8_000
