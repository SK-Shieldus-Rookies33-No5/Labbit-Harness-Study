"""Crash the real publication transaction. Reopen using the settlement-only entry point."""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from base_harness.run_db import NAME, RunDB, active_connection, publication
from base_harness.settlement import Criteria, IntegrityError, Rule, SettlementStore, digest

CRITERIA = Criteria(tuple(
    Rule(name, "csv", columns=("snapshot_id",), producer="evidence_inventory")
    for name in ("first", "last")
))
SNAPSHOTS = [SimpleNamespace(snapshot_id="snap-7", run_id="run")]
CSV = b"snapshot_id\r\nsnap-7\r\n"
MARKDOWN = b"# Fixed evidence\nsnap-7\n"


def _engine_process(root, phase):
    from test_time_budgets import FakePlanner, FakeWorker, _continue, _task

    from base_harness.engine import ExplorationEngine
    from base_harness.types import ObjectiveSpec, RunConstraints, to_jsonable

    class Store(SettlementStore):
        def collect_outputs(self, run, criteria, workers, snapshots, **kw):
            super().collect_outputs(run, criteria, workers, SNAPSHOTS, **kw)

        def resume_finalization(self, run, **kwargs):
            point = ""

            def trace(sql):
                nonlocal point
                # SQLite traces before execution. Exit on the *next* statement.
                if point == phase:
                    os._exit(72)
                if sql.startswith("INSERT INTO public_events") and "final_synthesis" in sql:
                    point = "synthesis"
                if sql.startswith("INSERT INTO receipts"):
                    point = "first" if "'first'" in sql else "last"
                if sql.startswith("INSERT INTO decisions"):
                    point = "decision"
                if sql.startswith("UPDATE archive SET head"):
                    point = "head"

            with publication(self.path):
                active_connection(self.path).set_trace_callback(trace)
                decision = super().resume_finalization(run, **kwargs)
            if phase == "committed":
                os._exit(72)
            return decision

    archive = RunDB(root / NAME)
    archive.initialize("run")

    def publish(result):
        doc = json.dumps({
            "run_id": "run", "settlement": result.settlement, "refs": ["snap-7"],
        }, sort_keys=True).encode()
        (root / "expected").write_bytes(doc)
        archive.publish("run", 0, {"run_id": "run", "revision": 0}, doc, MARKDOWN, previous=None)

    def record(_intent):
        with (root / "workers").open("a") as out:
            out.write("one\n")

    planner = FakePlanner([_continue(_task("one"))])
    engine = ExplorationEngine(planner, FakeWorker(on_execute=record))
    engine.run(
        ObjectiveSpec("offline", criteria=CRITERIA, constraints=RunConstraints(max_rounds=1)),
        run_id="run", settlement_store=Store(root / NAME), publish_result=publish,
        on_event=lambda event: archive.append_events([to_jsonable(event)]),
    )


def _crash(root, phase):
    process = subprocess.run([sys.executable, __file__, str(root), phase], timeout=30)
    assert process.returncode == 72
    return SettlementStore(root / NAME)


@pytest.mark.parametrize("phase", ["synthesis", "first", "last", "decision", "head", "committed"])
def test_sqlite_crash_replays_exact_public_bytes_once(tmp_path, phase):
    store = _crash(tmp_path, phase)
    expected = (tmp_path / "expected").read_bytes()
    if phase != "committed":
        assert store.read("run") is None and store.receipt_history("run") == []
        assert RunDB(store.path).history("run") == []
    first = store.resume_finalization("run")
    assert SettlementStore(store.path).resume_finalization("run") == first
    assert (tmp_path / "workers").read_text() == "one\n"
    assert first["cutoff"] == 2 and first["objective_outcome"] == "achieved"
    assert [r["seq"] for r in store.receipt_history("run")] == [1, 2]
    with closing(sqlite3.connect(store.path)) as db:
        assert db.execute("SELECT count(*) FROM decisions").fetchone() == (1,)
    detached = tmp_path / "detached"
    detached.mkdir()
    RunDB(store.path).backup(detached / NAME)
    restored = RunDB(detached / NAME)
    assert restored.report("run", "json", 0) == expected
    assert restored.report("run", "markdown", 0) == MARKDOWN
    assert json.loads(expected)["refs"] == ["snap-7"]
    for seq in (1, 2):
        assert SettlementStore(detached / NAME).open_receipt("run", seq) == CSV
    names = [event["event"] for event in restored.events("run")]
    assert names.count("final_synthesis") == names.count("engine_run_finished") == 1


def test_external_receipt_cannot_shift_a_prepared_cutoff(tmp_path):
    store = _crash(tmp_path, "first")
    assert store.receive("run", "first", origin="run", attempt="inventory",
                         sha256=digest(CSV), completed=True, data=CSV) == (3, "late_receipt")
    assert store.resume_finalization("run")["cutoff"] == 2
    assert [(r["seq"], r["disposition"]) for r in store.receipt_history("run")] == [
        (1, "accepted"), (2, "accepted"), (3, "late_receipt")
    ]


def test_prepared_input_mismatch_is_atomic(tmp_path):
    store = _crash(tmp_path, "decision")
    with store._tx() as db:
        db.execute("UPDATE pending_finalization SET doc=x'00'")
    with pytest.raises(IntegrityError):
        store.resume_finalization("run")
    assert store.read("run") is None and store.receipt_history("run") == []
    assert RunDB(store.path).history("run") == []


def test_engine_partial_retry_and_external_late_receipt_are_distinct(tmp_path):
    store = SettlementStore(tmp_path / NAME)
    store.start("run", CRITERIA)

    def external():
        return store.receive("run", "first", origin="run", attempt="inventory",
                             sha256=digest(CSV), completed=True, data=CSV)

    assert external() == (1, "accepted")
    for _ in range(2):
        store.collect_outputs("run", CRITERIA, {}, SNAPSHOTS)
    base = store.settle("run", "completed", "planner_completed")
    assert base["cutoff"] == 2
    store.collect_outputs("run", CRITERIA, {}, SNAPSHOTS)
    with pytest.raises(IntegrityError):
        store.collect_outputs("run", CRITERIA, {}, [])
    assert external() == (3, "late_receipt")
    assert store.read("run") == base


if __name__ == "__main__":
    _engine_process(Path(sys.argv[1]), sys.argv[2])
