"""LLM token usage of an engine run: planner + workers -> EngineRunResult.token_usage.

Contract and owners:
- `types.token_usage_counts` / `types.token_usage_report`: what counts as a token count
  (non-negative `int` only) and the published planner / workers / total shape.
- `engine.run_state.TokenUsageLedger`: the thread-safe sum.
- `engine.runtime` and the planner: where a model response's usage is recorded.

If this breaks, an operator reads a wrong LLM cost in report.json / report.md / the Artex UI,
or a run whose model clients report no tokens (every scripted fixture) changes its published
bytes. Expected sums below are worked out by hand from the scripted usages, not read back
from the code under test.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier, Lock
from typing import Any

import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.engine.run_state import TokenUsageLedger
from base_harness.engine.runtime import _accepts_keyword, _PlannerEventAdapter
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError
from base_harness.planner.iterative import run_finalize_call
from base_harness.redaction import sanitize_output
from base_harness.report.exporter import render_report_json
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB
from base_harness.tools import ToolRegistry
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    RunLifecycleStatus,
    ToolCall,
    ToolSpec,
    to_jsonable,
    token_usage_counts,
    token_usage_report,
)
from base_harness.verdict_tiers import public_result_view

ZERO = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

# Planner round 1: provider-native cache names, plus keys that are not token counts.
PLANNER_ROUND_1 = {
    "prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200,
    "cache_read_input_tokens": 300, "cache_creation_input_tokens": 50,
    "reasoning_tokens": 7, "bogus": None,
}
# Planner round 2: only prompt_tokens is a usable count.
PLANNER_ROUND_2 = {
    "prompt_tokens": 500, "completion_tokens": None, "total_tokens": "x",
    "cached_tokens": -1, "cache_creation_tokens": True,
}
PLANNER_EXPECTED = {
    "prompt_tokens": 1500, "completion_tokens": 200, "total_tokens": 1700,
    "cached_tokens": 300, "cache_creation_tokens": 50,
}
# Each worker: one tool-call step with full usage, then a final step that states no total.
WORKER_TOOL_STEP = {
    "prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110, "cached_tokens": 40,
}
WORKER_FINAL_STEP = {"prompt_tokens": 50, "completion_tokens": 5}
WORKERS = 4
# Per worker: prompt 150, completion 15, cached 40; the stated total (110) is below the parts,
# so the total is their sum (165).
WORKERS_EXPECTED = {
    "prompt_tokens": 600, "completion_tokens": 60, "total_tokens": 660, "cached_tokens": 160,
}
TOTAL_EXPECTED = {
    "prompt_tokens": 2100, "completion_tokens": 260, "total_tokens": 2360,
    "cached_tokens": 460, "cache_creation_tokens": 50,
}
EXPECTED = {"planner": PLANNER_EXPECTED, "workers": WORKERS_EXPECTED, "total": TOTAL_EXPECTED}
MARKDOWN_ROW = (
    "- **LLM 토큰 사용량 (계획기 + 워커):** 합계 2,360 (입력 2,100 · 출력 260) · "
    "계획기 1,700 (입력 1,500 · 출력 200) · 워커 660 (입력 600 · 출력 60) · "
    "캐시 읽기 460 · 캐시 쓰기 50"
)


# --------------------------------------------------------------------------- counting rules


@pytest.mark.parametrize(
    ("usage", "expected"),
    [
        (None, {}),
        ("prompt_tokens=3", {}),
        ([("prompt_tokens", 3)], {}),
        ({}, {}),
        ({"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7},
         {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}),
        # A provider total above the parts (separately billed reasoning) is kept.
        ({"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 9},
         {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 9}),
        # A missing or smaller total never publishes a total below its parts.
        ({"prompt_tokens": 3, "completion_tokens": 4},
         {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}),
        ({"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 5},
         {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}),
        ({"completion_tokens": 4}, {"completion_tokens": 4, "total_tokens": 4}),
        ({"total_tokens": 11}, {"total_tokens": 11}),
        # Not a non-negative int: skipped, each on its own.
        ({"prompt_tokens": None, "completion_tokens": "4", "total_tokens": 2.0}, {}),
        ({"prompt_tokens": True, "completion_tokens": -1, "total_tokens": 6},
         {"total_tokens": 6}),
        ({"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
         {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}),
        # Cache counts under either name; the canonical name wins when both are present.
        ({"prompt_tokens": 9, "cache_read_input_tokens": 5, "cache_creation_input_tokens": 2},
         {"prompt_tokens": 9, "total_tokens": 9, "cached_tokens": 5,
          "cache_creation_tokens": 2}),
        ({"cached_tokens": 5, "cache_read_input_tokens": 99}, {"cached_tokens": 5}),
        ({"cached_tokens": None, "cache_read_input_tokens": 6}, {"cached_tokens": 6}),
        # Unknown keys are not counts.
        ({"reasoning_tokens": 8, "cache_creation_5m_tokens": 3}, {}),
        # The largest published count is kept; anything above it is malformed and skipped.
        ({"prompt_tokens": 2**53 - 1}, {"prompt_tokens": 2**53 - 1, "total_tokens": 2**53 - 1}),
        ({"prompt_tokens": 2**53, "completion_tokens": 10**30, "total_tokens": 6},
         {"total_tokens": 6}),
        # A total derived from its parts stops at the largest published count.
        ({"prompt_tokens": 2**53 - 1, "completion_tokens": 5},
         {"prompt_tokens": 2**53 - 1, "completion_tokens": 5, "total_tokens": 2**53 - 1}),
    ],
)
def test_only_non_negative_integer_counts_are_counted(usage, expected) -> None:
    assert token_usage_counts(usage) == expected


def test_report_is_none_until_a_token_is_counted_and_recomputes_its_total() -> None:
    for empty in (None, {}, "x", {"planner": {}, "workers": None},
                  {"planner": ZERO, "workers": ZERO, "total": {"total_tokens": 99}}):
        assert token_usage_report(empty) is None
    partial = token_usage_report({"workers": {"prompt_tokens": 7, "cached_tokens": 0}})
    assert partial == {
        "planner": ZERO,
        "workers": {"prompt_tokens": 7, "completion_tokens": 0, "total_tokens": 7},
        "total": {"prompt_tokens": 7, "completion_tokens": 0, "total_tokens": 7},
    }
    # A supplied total that disagrees with its parts is replaced, and the result is stable.
    forged = {**EXPECTED, "total": {"prompt_tokens": 1, "completion_tokens": 1}}
    assert token_usage_report(forged) == EXPECTED
    assert token_usage_report(token_usage_report(forged)) == EXPECTED


def test_ledger_sums_exactly_under_concurrent_writers() -> None:
    ledger = TokenUsageLedger()
    threads, rounds = 16, 400
    start = Barrier(threads)

    def write(index: int) -> None:
        start.wait()
        role = "workers" if index % 2 else "planner"
        for _ in range(rounds):
            ledger.add(role, {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5,
                              "cached_tokens": 1})
            ledger.add(role, {"prompt_tokens": None})  # adds nothing
            ledger.report()  # readers interleave with writers

    with ThreadPoolExecutor(max_workers=threads) as pool:
        list(pool.map(write, range(threads)))
    calls = threads // 2 * rounds
    role = {"prompt_tokens": 3 * calls, "completion_tokens": 2 * calls,
            "total_tokens": 5 * calls, "cached_tokens": calls}
    assert ledger.report() == {
        "planner": role, "workers": role, "total": {key: 2 * value for key, value in role.items()}
    }


def test_ledger_sum_stops_at_the_largest_published_count() -> None:
    """Without the stop a sum above 2**53 - 1 would be published and read back inexactly."""
    top = 2**53 - 1
    ledger = TokenUsageLedger()
    for role in ("planner", "workers"):
        ledger.add(role, {"prompt_tokens": top - 1, "completion_tokens": 1, "total_tokens": top})
        ledger.add(role, {"prompt_tokens": 7, "completion_tokens": 2, "total_tokens": 9})
    role_sum = {"prompt_tokens": top, "completion_tokens": 3, "total_tokens": top}
    assert ledger.report() == {
        "planner": role_sum,
        "workers": role_sum,
        "total": {"prompt_tokens": top, "completion_tokens": 6, "total_tokens": top},
    }
    assert token_usage_report(ledger.report()) == ledger.report()


def test_ledger_ignores_malformed_usage_and_starts_empty() -> None:
    ledger = TokenUsageLedger()
    assert ledger.report() is None
    for junk in (None, 5, "usage", [1, 2], {"prompt_tokens": "9"}, {1: 2}):
        ledger.add("workers", junk)
    assert ledger.report() is None


# --------------------------------------------------------------------------- engine runs


def _text(value: str, usage: dict[str, Any] | None = None) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP, usage=usage or {})


def _decision(action: str, intents: Sequence[dict[str, Any]] = (), usage=None) -> ModelResponse:
    payload: dict[str, Any] = {"action": action, "summary": action, "intents": list(intents)}
    if action != "continue":
        payload["proposed_outcome"] = "achieved"
    return _text(json.dumps(payload), usage)


def _intent(intent_id: str) -> dict[str, Any]:
    return {
        "id": intent_id, "intent": f"Explore {intent_id}", "task": f"Execute {intent_id}",
        "instructions": f"Instructions for {intent_id}", "profile_id": "general",
        "max_steps": 3, "max_tool_calls": 2, "target": "",
    }


class _WorkerModel:
    """Every worker gets the same two steps, whichever thread asks: a tool call, then text."""

    def __init__(self, tool_step: dict[str, Any], final_step: dict[str, Any]) -> None:
        self._usages = (tool_step, final_step)
        self._lock = Lock()
        self.calls = 0

    def complete(self, messages: Sequence[Message], _tools: Sequence[dict[str, Any]]):
        with self._lock:
            self.calls += 1
            call_id = f"call-{self.calls}"
        if messages[-1].role == "user":
            return ModelResponse(
                Message("assistant", tool_calls=(ToolCall(call_id, "probe", {}),)),
                FinishReason.TOOL_CALLS, usage=self._usages[0],
            )
        return _text("worker done", self._usages[1])


def _run(tmp_path: Path, planner_usages, worker_usages, *, concurrency: int = 2):
    """Round 1 schedules four workers; round 2 completes."""
    probe = ToolSpec("probe", "Probe", {"type": "object"}, lambda _args, ctx: f"ok:{ctx.run_id}")
    planner = ScriptedClient([
        _decision("continue", [_intent(f"w{i}") for i in range(1, WORKERS + 1)],
                  planner_usages[0]),
        _decision("complete", usage=planner_usages[1]),
    ])
    worker = _WorkerModel(*worker_usages)
    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path / "runs"),
        model=worker, tools=[probe],
    )
    result = harness.run_iterative(
        ObjectiveSpec("Token accounting", constraints=RunConstraints(
            max_rounds=2, max_intents_per_round=WORKERS, max_concurrency=concurrency,
            max_total_steps=64, max_total_tool_calls=128,
        )),
        planner_model=planner,
    )
    assert result.status is RunLifecycleStatus.COMPLETED, result.error
    assert len(planner.calls) == 2 and worker.calls == 2 * WORKERS
    assert sorted(result.worker_artifacts) == ["w1", "w2", "w3", "w4"]
    return result


def _closed_copy(result, folder: Path) -> Path:
    """AGENTS.md: read the closed run.sqlite3 from a copy in another folder."""
    folder.mkdir()
    archive = folder / RUN_DB_NAME
    with closing(sqlite3.connect(result.events_path)) as db:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    shutil.copyfile(result.events_path, archive)
    return archive


def _published(archive: Path) -> tuple[dict, str]:
    with closing(sqlite3.connect(archive)) as db:
        raw, markdown = db.execute(
            "SELECT json,markdown FROM public_reports WHERE revision=0"
        ).fetchone()
    return json.loads(raw), markdown.decode() if isinstance(markdown, bytes) else markdown


@pytest.mark.parametrize("concurrency", [1, 2, 4])
def test_run_sums_planner_and_concurrent_worker_usage_into_the_published_report(
    tmp_path: Path, concurrency: int
) -> None:
    result = _run(
        tmp_path, (PLANNER_ROUND_1, PLANNER_ROUND_2), (WORKER_TOOL_STEP, WORKER_FINAL_STEP),
        concurrency=concurrency,
    )
    assert to_jsonable(result.token_usage) == EXPECTED
    # The worker report retains its provider-reported total and original keys.
    assert all(
        dict(artifact.result.usage) == {
            "prompt_tokens": 150, "completion_tokens": 15, "total_tokens": 110,
            "cached_tokens": 40,
        }
        for artifact in result.worker_artifacts.values()
    )
    assert public_result_view(to_jsonable(result))["token_usage"] == EXPECTED

    archive = _closed_copy(result, tmp_path / "elsewhere")
    report, markdown = _published(archive)
    assert report["token_usage"] == EXPECTED
    # The condition under which the UI and the read server accept a published document.
    assert sanitize_output(report) == report
    assert markdown.count(MARKDOWN_ROW) == 1
    # Token accounting has no settlement authority.
    assert "token" not in json.dumps(report["settlement"])
    # The stored bytes are the report of the result, and a result restored from the detached
    # archive carries the same counts (so a later revision publishes them again).
    detached = RunDB(archive)
    assert detached.report(detached.run_id(), "json", 0) == render_report_json(result).encode()
    assert to_jsonable(detached.result(result.run_id).token_usage) == EXPECTED


def test_run_without_reported_usage_publishes_no_token_usage(tmp_path: Path) -> None:
    result = _run(tmp_path, ({}, {}), ({}, {}))
    assert result.token_usage is None
    assert "token_usage" not in public_result_view(to_jsonable(result))
    report, markdown = _published(_closed_copy(result, tmp_path / "elsewhere"))
    assert "token_usage" not in report
    assert "token_usage" not in render_report_json(result)
    assert "토큰" not in markdown


def test_run_with_only_worker_usage_reports_a_zero_planner_bucket(tmp_path: Path) -> None:
    unusable = {"prompt_tokens": None, "completion_tokens": "12"}
    result = _run(tmp_path, ({}, unusable), (WORKER_TOOL_STEP, {}))
    workers = {"prompt_tokens": 400, "completion_tokens": 40, "total_tokens": 440,
               "cached_tokens": 160}
    assert to_jsonable(result.token_usage) == {
        "planner": ZERO, "workers": workers, "total": workers,
    }


def test_worker_counts_are_normalized_per_response_before_aggregation(tmp_path: Path) -> None:
    top = 2**53 - 1
    result = _run(tmp_path, ({}, {}), (
        {"total_tokens": 80, "cache_read_input_tokens": 2, "cache_creation_tokens": top},
        {"prompt_tokens": 20, "cached_tokens": 3, "cache_creation_tokens": 1},
    ))
    workers = {"prompt_tokens": 80, "completion_tokens": 0, "total_tokens": 400,
               "cached_tokens": 20, "cache_creation_tokens": top}
    assert to_jsonable(result.token_usage) == {
        "planner": ZERO, "workers": workers, "total": workers,
    }


# --------------------------------------------------------------------------- planner call sites


def test_round_sink_counts_usage_even_after_the_round_was_closed() -> None:
    ledger = TokenUsageLedger()
    sink = _PlannerEventAdapter(lambda *_args, **_kwargs: None, 1, ledger)
    sink._record_planner_usage({"prompt_tokens": 4, "completion_tokens": 1})
    sink._record_planner_cost(steps=1)
    assert sink.close() == (1, 0)
    # A response that arrives after the engine stopped waiting: no step, but its tokens count.
    sink._record_planner_cost(steps=1)
    sink._record_planner_usage({"prompt_tokens": 6, "completion_tokens": 2})
    assert sink.close() == (1, 0)
    assert ledger.report()["planner"] == {
        "prompt_tokens": 10, "completion_tokens": 3, "total_tokens": 13,
    }
    # The ledger is optional: older call sites build the sink without one.
    _PlannerEventAdapter(lambda *_args, **_kwargs: None, 1)._record_planner_usage({"x": 1})


def test_finalize_call_reports_every_response_including_a_discarded_truncated_one() -> None:
    seen: list[dict[str, Any]] = []
    truncated = ModelResponse(Message("assistant", "{"), FinishReason.LENGTH,
                              usage={"prompt_tokens": 30, "completion_tokens": 8})
    final = _text('{"summary":"ok"}', {"prompt_tokens": 40, "completion_tokens": 2})
    text = run_finalize_call(
        ScriptedClient([truncated, final]), [Message("user", "summarize")], 1000, PlannerError,
        on_response=lambda response: seen.append(dict(response.usage)),
    )
    assert text == '{"summary":"ok"}'
    assert seen == [{"prompt_tokens": 30, "completion_tokens": 8},
                    {"prompt_tokens": 40, "completion_tokens": 2}]


def test_permission_revision_reports_usage_only_to_a_planner_that_accepts_it() -> None:
    reply = ModelResponse(
        Message("assistant", '{"request_index":0,"operation":"remove_query","max_calls":2}'),
        FinishReason.STOP, usage={"prompt_tokens": 21, "completion_tokens": 9},
    )
    request = {"tool": "fetch", "method": "GET", "url": "https://t.test/a?q=1", "max_calls": 2}
    planner = Planner(ScriptedClient([reply, reply]), ToolRegistry())
    ledger = TokenUsageLedger()
    revised = planner.revise_permission(
        request, request_index=0, reason_code="invalid_url", purpose="general",
        record_usage=lambda usage: ledger.add("planner", usage),
    )
    assert revised["url"] == "https://t.test/a"
    assert ledger.report()["planner"] == {
        "prompt_tokens": 21, "completion_tokens": 9, "total_tokens": 30,
    }
    # The callback stays optional for existing callers.
    assert planner.revise_permission(
        request, request_index=0, reason_code="invalid_url", purpose="general",
    ) == revised

    def legacy(request, *, request_index, reason_code, purpose): ...
    def open_ended(request, **_kwargs): ...
    def positional_variadic(request, *record_usage): ...

    assert _accepts_keyword(planner.revise_permission, "record_usage")
    assert _accepts_keyword(open_ended, "record_usage")
    assert not _accepts_keyword(legacy, "record_usage")
    assert not _accepts_keyword(positional_variadic, "record_usage")
    assert not _accepts_keyword(len, "record_usage")
