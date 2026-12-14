"""Tests for the `intent-lineage` package bridge (Iter75, Phase 1)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from base_harness.lineage_pkg_bridge import (
    LineagePackageBridge,
    PageTooSmall,
    StaleResult,
    load_receipts,
)
from base_harness.types import (
    ExplorationState,
    Finding,
    IntentExecutionSummary,
    IntentTask,
    PlannerAction,
    PlannerDecision,
    StopReason,
)


def _make_task(
    intent_id: str,
    *,
    intent: str = "check",
    task: str = "check endpoint",
    depends_on: tuple[str, ...] = (),
    prior_intent_refs: tuple[str, ...] = (),
) -> IntentTask:
    return IntentTask(
        id=intent_id,
        intent=intent,
        task=task,
        instructions="inspect target",
        tools=("http_send",),
        max_steps=4,
        max_tool_calls=6,
        depends_on=depends_on,
        prior_intent_refs=prior_intent_refs,
    )


def _make_summary(
    intent_id: str,
    *,
    task: str = "check endpoint",
    verdicts: tuple[str, ...] = ("PASS",),
    evidence_ids: tuple[str, ...] = ("ev-1",),
    transaction_ids: tuple[str, ...] = ("tx-1",),
) -> IntentExecutionSummary:
    findings = tuple(
        Finding(
            check=f"chk_{i}",
            verdict=v,
            title=f"Finding {i}",
            target="https://example.test/api",
            rationale="observed",
        )
        for i, v in enumerate(verdicts)
    )
    return IntentExecutionSummary(
        round_index=1,
        intent_id=intent_id,
        worker_run_id=f"w-{intent_id}",
        intent=task,
        target="https://example.test/api",
        stop_reason=StopReason.COMPLETED,
        final_text="done",
        steps=2,
        tool_calls=3,
        findings=findings,
        evidence_ids=evidence_ids,
        transaction_ids=transaction_ids,
        discovered_assets=("https://example.test/api",),
        progressed=True,
    )


def test_bridge_lifecycle_dependencies_and_staleness():
    bridge = LineagePackageBridge("run-1")
    t1 = _make_task("r1_recon", intent="map endpoints", task="map public endpoints")
    bridge.declare_intent(t1)
    bridge.begin_intent("r1_recon")
    r1 = bridge.record_summary(
        _make_summary("r1_recon", task="map public endpoints", verdicts=("PASS", "FAIL"))
    )
    assert r1.value["verdict_counts"] == {"FAIL": 1, "PASS": 1}
    assert r1.evidence == ("ev-1", "tx-1")

    t2 = _make_task(
        "r2_verify",
        intent="verify finding",
        task="verify sql parameter",
        depends_on=("r1_recon", "missing_dep"),
    )
    bridge.declare_intent(t2)
    assert bridge.state("r2_verify").goal.needs == ("r1_recon",)

    # Begin ticket, then revise goal before recording -> StaleResult.
    bridge.begin_intent("r2_verify")
    bridge.declare_intent(
        _make_task(
            "r2_verify",
            intent="verify finding",
            task="verify sql parameter revised",
            depends_on=("r1_recon",),
        )
    )
    with pytest.raises(StaleResult):
        bridge.record_summary(_make_summary("r2_verify", task="verify sql parameter"))
    assert bridge.state("r2_verify").current is None

    # Recording with a fresh ticket succeeds.
    bridge.record_summary(_make_summary("r2_verify", task="verify sql parameter revised"))
    assert bridge.state("r2_verify").status == "current"


def test_bridge_sync_state_idempotent_and_overview_paging():
    t1 = _make_task("r1_a", intent="a", task="check a")
    t2 = _make_task("r1_b", intent="b", task="check b")
    t3 = _make_task("r2_c", intent="c", task="check c", prior_intent_refs=("r1_a",))
    state = ExplorationState(
        run_id="run-sync",
        decisions=(
            PlannerDecision(
                round_index=1, action=PlannerAction.CONTINUE, summary="r1", intents=(t1, t2),
            ),
            PlannerDecision(
                round_index=2, action=PlannerAction.CONTINUE, summary="r2", intents=(t3,),
            ),
        ),
        summaries=(
            _make_summary("r1_a", task="check a"),
            _make_summary("r1_b", task="check b"),
            _make_summary("r2_c", task="check c"),
        ),
    )

    bridge = LineagePackageBridge(state.run_id)
    assert bridge.sync_state(state) == 3
    # Repeating sync_state with identical state records 0 new results.
    assert bridge.sync_state(state) == 0

    # Withdraw one intent -> excluded from active rows, counted in counts.
    bridge.withdraw_intent("r1_b")
    pages = bridge.overview_pages(max_bytes=512)
    keys = [row["key"] for page in pages for row in page["rows"]]
    assert keys == ["r1_a", "r2_c"]
    assert pages[0]["counts"]["withdrawn"] == 1
    assert pages[0]["counts"]["current"] == 2

    with pytest.raises(PageTooSmall):
        bridge.overview().page(max_bytes=16)


def test_bridge_archive_receipts_restore_and_direct_overview(tmp_path: Path):
    db_path = tmp_path / "private" / "lineage_core.sqlite3"
    receipts_path = tmp_path / "private" / "lineage_receipts.jsonl"

    bridge = LineagePackageBridge("run-archive")
    bridge.declare_intent(_make_task("r1_a", intent="a", task="first task"))
    bridge.record_summary(_make_summary("r1_a", task="first task", verdicts=("PASS",)))
    history_at_r1 = bridge.export_history()
    receipt_1 = bridge.save_archive(db_path, receipts_path=receipts_path)

    bridge.declare_intent(
        _make_task("r2_b", intent="b", task="second task", prior_intent_refs=("r1_a",))
    )
    bridge.record_summary(_make_summary("r2_b", task="second task", verdicts=("FAIL",)))
    receipt_2 = bridge.save_archive(db_path, receipts_path=receipts_path)

    loaded = load_receipts(receipts_path)
    assert loaded == [receipt_1, receipt_2]

    # Point-in-time restore matches exact exported history at receipt 1.
    restored_r1 = LineagePackageBridge.from_archive(db_path, receipt_1)
    assert restored_r1.export_history() == history_at_r1
    assert restored_r1.known_keys() == {"r1_a"}

    # Low-RAM direct SQLite overview matches point-in-time and latest states.
    ov_r1 = LineagePackageBridge.read_archive_overview(db_path, receipt_1)
    ov_now = LineagePackageBridge.read_archive_overview(db_path)
    data_r1 = json.loads(ov_r1.page(max_bytes=4096).data.decode("utf-8"))
    data_now = json.loads(ov_now.page(max_bytes=4096).data.decode("utf-8"))
    assert [r["key"] for r in data_r1["rows"]] == ["r1_a"]
    assert [r["key"] for r in data_now["rows"]] == ["r1_a", "r2_b"]
