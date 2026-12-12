"""ENH-06 AT-25 / Iter43 C-16. A checkpoint never grants discovery release."""

import json
import sqlite3
from contextlib import closing

import pytest
from discovery_release_support import (
    ScriptPlanner,
    ScriptWorker,
    complete,
    continue_,
    intent,
    policy,
    record,
)
from test_enh06_checkpoint_contract import _writer
from test_planner_conditional_guidance import _payload

from base_harness import private_files
from base_harness.discovery_release import DiscoveryReleasePolicy
from base_harness.engine import checkpoint
from base_harness.engine.run_state import _RunAccumulator
from base_harness.engine.runtime import ExplorationEngine
from base_harness.run_checkpoint import STORE_NAME, CheckpointSupport, CloseReason
from base_harness.tools.secret_index import CoverageGap
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ObjectiveSpec

pytestmark = pytest.mark.skipif(not private_files.platform_supported(), reason="private store")
SPEC = ObjectiveSpec("find things")
ITEM = record("https://t.test/round-one-value")


@pytest.mark.parametrize("suspended", [False, True])
def test_non_quiescent_release_closes_without_writing_discovery(tmp_path, suspended):
    writer, pinned, _ = _writer(tmp_path)
    release, _ = policy(secrets=["round-one-value"])
    acc = _RunAccumulator("run", SPEC, discovery_release=None if suspended else release)
    worker = ScriptWorker({"i1": (ITEM,)})
    acc.summaries.append(worker.execute_intent(intent("i1"), run_id="run", round_index=1).summary)
    acc.refresh_release()
    try:
        reason = writer.commit_round(
            1, lambda: {checkpoint.ACCUMULATOR: checkpoint.export_accumulator(acc)}, first=True
        )
        expected = CloseReason.COVERAGE_UNVERIFIED if suspended else CloseReason.WITHHELD_STATE
        assert reason is expected and writer.latched
        path = tmp_path / "run" / "private" / STORE_NAME
        data = path.read_bytes()
        assert ITEM.value.encode() not in data and ITEM.discovery_id.encode() not in data
        writer.finish_close()
        assert not path.exists()
    finally:
        writer.shutdown()
        pinned.close()


def test_recovery_withholds_before_first_snapshot_planner_and_worker(tmp_path):
    writer, pinned, _ = _writer(tmp_path)
    path = tmp_path / "run" / "private" / STORE_NAME
    backup = tmp_path / "round-one.sqlite3"
    follow = continue_(2, "follow", intent("i2", discovery_ids=(ITEM.discovery_id,)))

    def save_checkpoint(state):
        # Snapshot the last committed round before dispatch. Let the live twin continue.
        with closing(sqlite3.connect(path)) as src, closing(sqlite3.connect(backup)) as dest:
            src.backup(dest)
        return follow

    planner = ScriptPlanner([continue_(1, "start", intent("i1")), save_checkpoint, complete(3)])
    worker = ScriptWorker({"i1": (ITEM,)})
    engine = ExplorationEngine(planner, worker, discovery_release=policy()[0])
    try:
        result = engine.run(SPEC, run_id="run", checkpoint=writer)
        assert writer.reason is CloseReason.LOOP_EXIT
    finally:
        writer.shutdown()
        pinned.close()
    assert ITEM.value in repr(result.state)
    assert ITEM.value in json.dumps(_payload(SPEC, planner.states[1]))
    assert ITEM.value in repr(worker.received["i2"])

    with closing(sqlite3.connect(backup)) as db:
        _, generations, states = checkpoint.read_store(db, "run")
    assert generations[-1].round_index == 1
    stored = states[checkpoint.ACCUMULATOR].scalars["release_withdrawals"]
    assert stored == 0
    plan = checkpoint.ResumePlan("run", 1, 2, states)
    planner = ScriptPlanner([follow, complete(3)])
    worker = ScriptWorker()
    snapshots = []
    store = TransactionStore()
    store.register_run_secrets("run")
    release_policy = DiscoveryReleasePolicy(store, "run")
    engine = ExplorationEngine(planner, worker, discovery_release=release_policy)
    engine.checkpoint_support = CheckpointSupport(
        store, "run",
        mark_resumed=lambda: store.mark_run_secret_coverage_incomplete("run", CoverageGap.RESUMED),
    )
    engine.run(SPEC, run_id="run", resume=plan, on_state=lambda s, *_: snapshots.append(s))
    assert snapshots[0].discovery_withheld_count == 1
    release = planner.states[0].discovery_release
    assert release.suspended
    assert release.withheld_ids == {ITEM.discovery_id}
    assert release.withdrawals == stored + 1
    request = _payload(SPEC, planner.states[0])
    assert request["discovery_withheld_count"] == 1
    for surface in (repr(snapshots[0]), json.dumps(request), repr(worker.received["i2"])):
        assert ITEM.value not in surface and ITEM.discovery_id not in surface


def test_quiescent_withdrawal_count_survives_restore():
    release, _ = policy()
    acc = _RunAccumulator("run", SPEC, discovery_release=release)
    acc.release.restore((), 4)
    worker = ScriptWorker({"i1": (ITEM,)})
    acc.summaries.append(worker.execute_intent(intent("i1"), run_id="run", round_index=1).summary)
    acc.refresh_release()
    state = checkpoint.export_accumulator(acc)
    assert state.scalars["release_withdrawals"] == 4
    restored = _RunAccumulator("run", SPEC, discovery_release=release)
    checkpoint.restore_accumulator(restored, checkpoint.RestoredParticipant(
        state.version, state.scalars, state.collections,
    ))
    assert restored.release.state.withdrawals == 5
    assert restored.release.state.withheld_ids == {ITEM.discovery_id}
