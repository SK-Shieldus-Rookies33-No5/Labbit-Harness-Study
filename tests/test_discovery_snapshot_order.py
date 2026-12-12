"""Iter43 C-6 and C-18: live snapshots in build order, and one sealed decision per run.

Contract owners: `discovery_release.SnapshotObserver` and its use in `ExplorationEngine.run`
(`notify_state`, the seal, the exception path), `_RunAccumulator.build_public_state` (H2) and
`public_worker_artifacts` (H3). What a user would observe if it broke: the live status shows a
withdrawn discovery again because an older snapshot was installed after a newer one, a
snapshot appears after the run was sealed, or the result state and the result artifacts of one
run disagree about a record.
"""

from __future__ import annotations

import json
from threading import Event, Lock, Thread

from discovery_release_support import (
    RUN,
    ScriptPlanner,
    ScriptWorker,
    complete,
    continue_,
    intent,
    policy,
    record,
    run,
)

from base_harness.discovery_release import SnapshotObserver
from base_harness.engine.run_state import _RunAccumulator
from base_harness.types import (
    IntentExecutionSummary,
    ObjectiveSpec,
    StopReason,
    to_jsonable,
)

MARKER = "MRKSNAP-2209"


def _blob(state) -> str:
    return json.dumps(to_jsonable(state), ensure_ascii=False)


def test_c6_a_withheld_record_is_in_no_snapshot_at_any_time():
    hidden = record(f"https://t.test/{MARKER}")
    release, store = policy()
    store.register_run_secrets(RUN, MARKER)
    planner = ScriptPlanner([continue_(1, "look", intent("i1")), complete(2)])
    seen = run(planner, ScriptWorker(records={"i1": (hidden,)}), release)
    assert len(seen.snapshots) > 3
    for snapshot in seen.snapshots:
        blob = _blob(snapshot)
        assert MARKER not in blob and hidden.discovery_id not in blob


def test_c6_twin_a_released_record_is_in_the_first_snapshot_after_its_summary():
    shown = record("https://t.test/shown")
    release, _store = policy()
    planner = ScriptPlanner([continue_(1, "look", intent("i1")), complete(2)])
    seen = run(planner, ScriptWorker(records={"i1": (shown,)}), release)
    first = next(
        i for i, s in enumerate(seen.snapshots) if any(x.intent_id == "i1" for x in s.summaries)
    )
    state = seen.snapshots[first]
    assert [d for s in state.summaries for d in s.discoveries] == [shown]
    (node,) = [n for n in state.nodes if n.node_id == f"discovery:{shown.discovery_id}"]
    assert node.label == "url https://t.test/shown"


def _accumulator_with_released_record():
    item = record(f"https://t.test/{MARKER}")
    release, store = policy()
    acc = _RunAccumulator(RUN, ObjectiveSpec("x"), discovery_release=release)
    acc.record_summary(
        intent("i1"),
        IntentExecutionSummary("i1", "w1", 1, "w", "", StopReason.COMPLETED, "", 1, 1,
                               discoveries=(item,)),
    )
    return acc, store, item


def _contains(state, item) -> bool:
    return any(d == item for s in state.summaries for d in s.discoveries)


def test_c6_a_stale_snapshot_is_never_installed_after_a_newer_one():
    acc, store, item = _accumulator_with_released_record()
    installed: list[tuple[int, object]] = []
    observer = SnapshotObserver(lambda state: installed.append((observer.installed_number,
                                                                state)))
    state_lock = Lock()
    built, go = Event(), Event()

    def notify(hold: bool) -> None:
        # The engine's `notify_state`: numbered and built under `state_lock`, installed after.
        with state_lock:
            number = observer.number()
            snapshot = acc.build_public_state()
        if hold:
            built.set()
            go.wait(5)
        observer.install(number, (snapshot,))

    first = Thread(target=notify, args=(True,))
    first.start()
    assert built.wait(5)
    store.register_run_secrets(RUN, MARKER)  # withdraws the released record
    second = Thread(target=notify, args=(False,))
    second.start()
    second.join(5)
    go.set()
    first.join(5)
    numbers = [n for n, _ in installed]
    assert numbers == sorted(set(numbers))  # strictly rising
    assert observer.stale_dropped == 1
    assert not _contains(installed[-1][1], item)
    # After the seal nothing is installed.
    observer.install(observer.number(), (acc.build_public_state(),), final=True)
    count = len(installed)
    observer.install(observer.number(), (acc.build_public_state(),))
    assert len(installed) == count and observer.late_dropped == 1


def test_c6_mutation_assigning_whatever_arrives_installs_the_stale_snapshot_last():
    """What base did (`manager.py:948-952` assigned unconditionally): the check above fails."""
    acc, store, item = _accumulator_with_released_record()
    stale = acc.build_public_state()
    store.register_run_secrets(RUN, MARKER)
    fresh = acc.build_public_state()
    arrived = [fresh, stale]  # the stale builder delivers last
    assert _contains(arrived[-1], item) and not _contains(fresh, item)


def test_c6_the_last_installed_snapshot_is_the_sealed_state():
    shown = record("https://t.test/shown")
    release, _store = policy()
    planner = ScriptPlanner([continue_(1, "look", intent("i1")), complete(2)])
    seen = run(planner, ScriptWorker(records={"i1": (shown,)}), release)
    assert _blob(seen.snapshots[-1]) == _blob(seen.result.state)


# ------------------------------------------------------------------ C-18: one sealed decision


def test_c18_state_artifacts_and_last_snapshot_release_the_same_records(monkeypatch):
    item = record(f"https://t.test/{MARKER}")
    release, store = policy()
    original = _RunAccumulator.build_public_state
    fired = {"done": False}

    def fault_hook(self):
        state = original(self)
        if self.release.sealed is not None and not fired["done"]:
            # Between the result state and the result artifacts.
            fired["done"] = True
            store.register_run_secrets(RUN, MARKER)
        return state

    monkeypatch.setattr(_RunAccumulator, "build_public_state", fault_hook)
    planner = ScriptPlanner([continue_(1, "look", intent("i1")), complete(2)])
    seen = run(planner, ScriptWorker(records={"i1": (item,)}), release)
    assert fired["done"]
    in_state = _contains(seen.result.state, item)
    in_artifacts = any(
        d == item for a in seen.result.worker_artifacts.values() if a.summary
        for d in a.summary.discoveries
    )
    assert in_state == in_artifacts == _contains(seen.snapshots[-1], item)
