"""Tests for the `intent-lineage` package bridge (Iter75, Phase 1)."""

from __future__ import annotations

import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from base_harness.lineage_pkg_bridge import (
    LineageArchiveSink,
    LineagePackageBridge,
    PageTooSmall,
    StaleResult,
    build_planner_overview,
    load_receipts,
    verify_lineage_archive,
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


def test_phase2_planner_overview_projection_and_wiring():
    from base_harness.core_compat_wiring import ledger_projector_for
    from base_harness.planner.projection import StablePrefixProjector
    from base_harness.types import ObjectiveSpec

    payload = {
        "run_id": "run-ov",
        "intent_ledger": [
            {
                "folded_round": 1,
                "sha256": "0" * 64,
                "intents": [
                    {"id": "r1_a", "subject": "recon", "end": "completed", "pass": 1, "fail": 0},
                    {"id": "r1_b", "subject": "headers", "end": "completed", "pass": 0, "fail": 1},
                ],
                "folded": True,
            },
            {
                "id": "r2_c",
                "round": 2,
                "subject": "sqli",
                "end": "completed",
                "clean": True,
                "vis": "shareable",
                "skip": "",
                "outcomes": [["sqli", "PASS"]],
            },
        ],
    }
    ov = build_planner_overview(payload, max_bytes=4096)
    assert ov is not None
    assert ov["scope"] == "run-ov"
    assert [row["key"] for row in ov["rows"]] == ["r1_a", "r1_b", "r2_c"]
    assert ov["counts"]["current"] == 3
    assert ov["truncated"] is False

    # StablePrefixProjector attaches lineage_working_overview at tail only when opted in.
    proj_off = StablePrefixProjector(threshold_bytes=10_000_000)
    out_off = proj_off.project(payload, current_round=3)
    assert "lineage_working_overview" not in out_off

    proj_on = StablePrefixProjector(threshold_bytes=10_000_000, attach_lineage_overview=True)
    out_on = proj_on.project(payload, current_round=3)
    assert list(out_on.keys())[-1] == "lineage_working_overview"
    assert out_on["lineage_working_overview"]["counts"]["current"] == 3

    spec_on = ObjectiveSpec(
        objective="g", ledger_projection="stable_prefix", core_compat=True,
    )
    spec_off = ObjectiveSpec(
        objective="g", ledger_projection="stable_prefix", core_compat=False,
    )
    assert getattr(ledger_projector_for(spec_on), "attach_lineage_overview", False) is True
    assert getattr(ledger_projector_for(spec_off), "attach_lineage_overview", True) is False


def test_phase3_archive_sink_resume_and_verify(tmp_path: Path):
    run_dir = tmp_path / "run-resume"
    t1 = _make_task("r1_a", intent="a", task="first task")
    s1 = _make_summary("r1_a", task="first task", verdicts=("PASS",))
    state_r1 = ExplorationState(
        run_id="run-resume",
        decisions=(
            PlannerDecision(
                round_index=1, action=PlannerAction.CONTINUE, summary="r1", intents=(t1,),
            ),
        ),
        summaries=(s1,),
    )

    # First run saves receipt #1.
    sink1 = LineageArchiveSink.open_or_restore("run-resume", run_dir)
    rc1 = sink1.checkpoint_state(state_r1)
    assert rc1 is not None
    # No-op checkpoint when state did not change.
    assert sink1.checkpoint_state(state_r1) is None

    # Simulated restart/resume reloads the existing SQLite archive and appends receipt #2.
    sink2 = LineageArchiveSink.open_or_restore("run-resume", run_dir)
    assert sink2.checkpoint_state(state_r1) is None

    t2 = _make_task("r2_b", intent="b", task="second task", prior_intent_refs=("r1_a",))
    s2 = _make_summary("r2_b", task="second task", verdicts=("FAIL",))
    state_r2 = ExplorationState(
        run_id="run-resume",
        decisions=(
            *state_r1.decisions,
            PlannerDecision(
                round_index=2, action=PlannerAction.CONTINUE, summary="r2", intents=(t2,),
            ),
        ),
        summaries=(s1, s2),
    )
    rc2 = sink2.checkpoint_state(state_r2)
    assert rc2 is not None and rc2 != rc1

    audit = verify_lineage_archive(run_dir)
    assert audit["present"] is True
    assert audit["ok"] is True
    assert audit["receipt_count"] == 2
    assert audit["active_count"] == 2
    assert audit["counts"]["current"] == 2

    # Tampered SQLite archive fails closed.
    sink2.db_path.write_bytes(b"corrupted-sqlite-bytes")
    bad = verify_lineage_archive(run_dir)
    assert bad["present"] is True
    assert bad["ok"] is False


def test_iter78_p1_p2_regressions(tmp_path: Path):
    from base_harness.context_compaction import _cap_tail
    from base_harness.planner.projection import StablePrefixProjector

    # 1. Child-before-parent topological declaration + unsorted evidence idempotency.
    child = _make_task("r1_child", intent="c", task="child", depends_on=("r1_parent",))
    parent = _make_task("r1_parent", intent="p", task="parent")
    s_parent = _make_summary(
        "r1_parent", task="parent", evidence_ids=("ev-z", "ev-a"), transaction_ids=("tx-2", "tx-1")
    )
    s_child = _make_summary("r1_child", task="child", evidence_ids=("ev-c",), transaction_ids=())
    state = ExplorationState(
        run_id="run-topo",
        decisions=(
            PlannerDecision(
                round_index=1,
                action=PlannerAction.CONTINUE,
                summary="r1",
                intents=(child, parent),
            ),
        ),
        summaries=(s_parent, s_child),
    )
    bridge = LineagePackageBridge("run-topo")
    assert bridge.sync_state(state) == 2
    assert bridge.state("r1_child").goal.needs == ("r1_parent",)
    history_len = len(bridge.lineage.history())
    assert bridge.sync_state(state) == 0
    assert len(bridge.lineage.history()) == history_len

    # 2. Scope mismatch on resume fails closed.
    run_dir = tmp_path / "run-scope"
    sink = LineageArchiveSink.open_or_restore("run-topo", run_dir)
    sink.checkpoint_state(state)
    with pytest.raises(ValueError, match="scope mismatch"):
        LineageArchiveSink.open_or_restore("run-other", run_dir)

    # 4. Overview strict final serialized byte limit + projector threshold budget guard.
    many_ledger = [
        {
            "id": f"r1_i{i}",
            "round": 1,
            "subject": f"endpoint-{i}",
            "end": "completed",
            "clean": True,
            "vis": "shareable",
            "skip": "",
            "outcomes": [["chk", "PASS"]],
        }
        for i in range(40)
    ]
    big_payload = {"run_id": "run-budget", "intent_ledger": many_ledger}
    ov = build_planner_overview(big_payload, max_bytes=1024)
    assert ov is not None
    assert len(json.dumps(ov, ensure_ascii=False).encode("utf-8")) <= 1024

    base_bytes = len(json.dumps(big_payload, ensure_ascii=False).encode("utf-8"))
    proj_tight = StablePrefixProjector(
        threshold_bytes=base_bytes + 32, attach_lineage_overview=True, overview_max_bytes=4096,
    )
    out_tight = proj_tight.project(big_payload, current_round=2)
    assert "lineage_working_overview" not in out_tight

    # 5. Conflicting owner IDs (intent_id vs source_intent_id) must NOT fold.
    conflict_payload = {
        "run_id": "run-conflict",
        "intent_ledger": [
            {
                "id": "r1_a",
                "round": 1,
                "profile": "general",
                "subject": "s1",
                "end": "completed",
                "clean": True,
                "vis": "shareable",
                "skip": "",
                "blockers": [],
                "outcomes": [["chk", "PASS"]],
                "extra_pad": "x" * 400,
            },
            {
                "id": "r4_b",
                "round": 4,
                "profile": "general",
                "subject": "s4",
                "end": "completed",
                "clean": True,
                "vis": "shareable",
                "skip": "",
                "blockers": [],
                "outcomes": [["chk", "PASS"]],
            },
        ],
        "findings": [
            {
                "check": "chk",
                "verdict": "PASS",
                "title": "conflict " + ("y" * 200),
                "target": "https://example.test/a",
                "intent_id": "r1_a",
                "source_intent_id": "r4_b",
            },
        ],
    }
    proj_conf = StablePrefixProjector(threshold_bytes=1, fold_history_sections=True)
    out_conf = proj_conf.project(conflict_payload, current_round=5)
    assert all("folded_findings_round" not in f for f in out_conf["findings"])

    # 6. Compaction marker count accounting: 32-item batch + 48 live -> keep 12 omits 68 (not 37).
    assets_payload = {
        "discovered_assets": [
            {"folded_assets_batch": 0, "range": [0, 32], "count": 32, "sha256": "0" * 64}
        ]
        + [f"https://example.test/r/{i}" for i in range(32, 80)]
    }
    omitted = _cap_tail(assets_payload, "discovered_assets", "discovered_assets_omitted_count", 12)
    assert omitted == 68
    assert assets_payload["discovered_assets_omitted_count"] == 68


@pytest.fixture
def three_editions(tmp_path):
    sink = LineageArchiveSink("audit", tmp_path)
    state = ExplorationState(run_id="audit")
    for rnd in range(1, 4):
        key = f"item-{rnd}"
        decision = PlannerDecision(rnd, PlannerAction.CONTINUE, key, (_make_task(key),))
        state = replace(
            state,
            decisions=(*state.decisions, decision),
            summaries=(*state.summaries, _make_summary(key)),
        )
        assert sink.checkpoint_state(state) is not None
    audit = verify_lineage_archive(tmp_path)
    assert audit["ok"] is True and audit["receipt_count"] == 3
    return sink


@pytest.mark.parametrize(
    ("editions", "error"),
    [
        (None, "missing or empty"),
        ((), "missing or empty"),
        ((1,), "do not match SQLite"),
        ((2, 1), "not strictly increasing"),
        ((1, 2, 2, 3), "not strictly increasing"),
        ((1, 3), "do not match SQLite"),  # latest still matches, middle edition missing
    ],
    ids=["missing", "empty", "truncated", "reversed", "duplicate", "gap"],
)
def test_verify_requires_all_editions_in_order(three_editions, editions, error):
    path = three_editions.receipts_path
    lines = path.read_bytes().splitlines(keepends=True)
    if editions is None:
        path.unlink()
    else:
        path.write_bytes(b"".join(lines[i - 1] for i in editions))
    audit = verify_lineage_archive(three_editions.run_dir)
    assert audit["present"] and audit["ok"] is False
    assert error in audit["error"]


@pytest.mark.parametrize("field", ["scope", "sha256", "count"])
def test_verify_rejects_forged_middle_receipt(three_editions, field):
    path = three_editions.receipts_path
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    rows[1][field] = {"scope": "another", "sha256": "0" * 64, "count": 3}[field]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    audit = verify_lineage_archive(three_editions.run_dir)
    assert audit["present"] and audit["ok"] is False
    if field == "scope":
        assert "scope mismatch" in audit["error"]
    else:
        assert "unknown receipt" in audit["error"]


@pytest.mark.parametrize("scope", ["실행📚", "실행\u2028📚"])
def test_unicode_archive_survives_detached_restore(tmp_path, scope):
    key, description = "카드🔎", "색인 café 🌐"
    sink = LineageArchiveSink(scope, tmp_path / "live")
    sink.bridge.declare_intent(_make_task(key, task=description))
    sink.bridge.record_summary(_make_summary(key, evidence_ids=("증거🧾",), transaction_ids=()))
    expected = sink.bridge.export_history()
    receipt = sink.checkpoint_state(ExplorationState(run_id=scope))
    isolated = tmp_path / "copy"
    shutil.copytree(sink.run_dir, isolated)
    assert load_receipts(isolated / "private/lineage_receipts.jsonl") == [receipt]
    restored = LineageArchiveSink.open_or_restore(scope, isolated)
    assert restored.bridge.export_history() == expected
    assert restored.bridge.state(key).goal.description == description
    assert restored.bridge.state(key).current.evidence == ("증거🧾",)
    assert verify_lineage_archive(isolated)["ok"] is True


def _dag_state(*tasks, summaries=()):
    decision = PlannerDecision(1, PlannerAction.CONTINUE, "graph", tasks)
    return ExplorationState(run_id="dag", decisions=(decision,), summaries=summaries)


def test_child_first_diamond_replay_keeps_the_exact_event_history():
    state = _dag_state(
        _make_task("leaf", depends_on=("left", "right"), prior_intent_refs=("left",)),
        _make_task("right", prior_intent_refs=("root",)),
        _make_task("left", depends_on=("root",)),
        _make_task("root"),
        summaries=tuple(
            _make_summary(key, evidence_ids=("z", "a", "z"), transaction_ids=("2", "1", "2"))
            for key in ("root", "left", "right", "leaf")
        ),
    )
    bridge = LineagePackageBridge(state.run_id)
    assert bridge.sync_state(state) == 4
    assert bridge.state("leaf").goal.needs == ("left", "right")
    for key in ("left", "right"):
        assert bridge.state(key).goal.needs == ("root",)
    assert bridge.state("leaf").current.evidence == ("1", "2", "a", "z")
    history = bridge.export_history()
    assert len(bridge.lineage.history()) == 8
    reordered = replace(state, summaries=tuple(
        replace(s, evidence_ids=(" a ", "z", "a"), transaction_ids=("1", "2", "1", "a"))
        for s in state.summaries
    ))
    for replay in (state, reordered, state):
        assert bridge.sync_state(replay) == 0
        assert len(bridge.lineage.history()) == 8
        assert bridge.export_history() == history

    bridge.record_summary(_make_summary("root", evidence_ids=("new",)))
    assert [bridge.state(k).status for k in ("left", "right", "leaf")] == [
        "stale", "stale", "blocked",
    ]


@pytest.mark.parametrize("order", [("A", "B"), ("B", "A")])
def test_cycle_is_rejected_before_partial_declaration_even_on_retry(order):
    cycle = {
        "A": _make_task("A", depends_on=("B",)),
        "B": _make_task("B", prior_intent_refs=("A",)),
    }
    state = _dag_state(_make_task("independent"), *(cycle[k] for k in order))
    bridge = LineagePackageBridge(state.run_id)
    before = bridge.export_history()
    for _ in range(2):
        with pytest.raises(ValueError, match="cyclic"):
            bridge.sync_state(state)
        assert bridge.export_history() == before
        assert bridge.known_keys() == set()


def test_withdrawn_parent_blocks_existing_child_and_is_not_a_new_input(tmp_path):
    bridge = LineagePackageBridge("dag")
    bridge.sync_state(_dag_state(
        _make_task("child", depends_on=("parent",)), _make_task("parent"),
        summaries=(_make_summary("parent"), _make_summary("child")),
    ))
    bridge.withdraw_intent("parent")
    path = tmp_path / "archive.sqlite3"
    receipt = bridge.save_archive(path)
    restored = LineagePackageBridge.from_archive(path, receipt)
    assert restored.known_keys() == {"child"}
    assert restored.state("parent").status == "withdrawn"
    assert restored.state("child").status == "blocked"
    assert restored.state("child").waiting_for == ("parent",)
    with pytest.raises(ValueError, match="missing inputs"):
        restored.begin_intent("child")
    new = restored.declare_intent(
        _make_task("new", depends_on=("parent",), prior_intent_refs=("parent",))
    )
    assert new.needs == ()
    assert restored.state("parent").status == "withdrawn"


@pytest.mark.parametrize("change", ["goal", "parent-result"])
def test_in_flight_ticket_rejects_revision_without_appending_history(change):
    child = _make_task("child", depends_on=("parent",))
    bridge = LineagePackageBridge("dag")
    bridge.sync_state(_dag_state(child, _make_task("parent"), summaries=(_make_summary("parent"),)))
    bridge.begin_intent("child")
    if change == "goal":
        bridge.declare_intent(replace(child, task="revised"))
    else:
        bridge.record_summary(_make_summary("parent", evidence_ids=("new",)))
    before = bridge.export_history()
    with pytest.raises(StaleResult):
        bridge.record_summary(_make_summary("child"))
    assert bridge.export_history() == before
    assert bridge.state("child").current is None
    bridge.begin_intent("child")
    result = bridge.record_summary(_make_summary("child"))
    assert result.inputs == (("parent", bridge.state("parent").current.id),)
