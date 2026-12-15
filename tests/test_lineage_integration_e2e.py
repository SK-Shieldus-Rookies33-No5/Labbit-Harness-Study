"""Real engine boundaries, isolated SQLite recovery and optional archive failures."""

from __future__ import annotations

import logging
import shutil
import sqlite3
import tomllib
from contextlib import closing
from pathlib import Path

import pytest
from discovery_release_support import ScriptPlanner, ScriptWorker, complete, continue_, intent
from test_enh06_checkpoint_contract import _writer

from base_harness import private_files
from base_harness.engine import ExplorationEngine, checkpoint
from base_harness.lineage_pkg_bridge import (
    LineageArchiveSink,
    LineagePackageBridge,
    load_receipts,
    verify_lineage_archive,
)
from base_harness.run_checkpoint import STORE_NAME, CheckpointSupport
from base_harness.types import ExplorationState, ObjectiveSpec, RunConstraints

FIRST = continue_(1, "start", intent("one"))
SECOND = continue_(2, "follow", intent("two"))
SPEC = ObjectiveSpec("catalogue records", core_compat=True)


def _assert_chain(directory: Path, run_id: str):
    db = directory / "private/lineage_core.sqlite3"
    receipts = load_receipts(directory / "private/lineage_receipts.jsonl")
    # One declaration and one worker result per round. COMPLETE adds no history.
    assert [(r.scope, r.count) for r in receipts] == [(run_id, 2), (run_id, 4)]
    for receipt, keys in zip(receipts, [{"one"}, {"one", "two"}], strict=True):
        restored = LineagePackageBridge.from_archive(db, receipt)
        assert restored.known_keys() == keys
        for key in keys:
            assert restored.state(key).current.evidence == (f"worker:w-{key}",)
    audit = verify_lineage_archive(directory)
    assert audit["present"] and audit["ok"] is True
    assert audit["scope"] == run_id and audit["receipt_count"] == 2


@pytest.mark.parametrize("round_limit", [2, 3], ids=["exit-saves", "exit-deduplicates"])
def test_implicit_run_id_archives_at_round_boundaries_and_exit(tmp_path, round_limit):
    receipts = tmp_path / "private/lineage_receipts.jsonl"
    observed = []

    def at_boundary(state):
        observed.append([(r.scope, r.count) for r in load_receipts(receipts)])
        return SECOND if len(state.summaries) == 1 else complete(3)

    planner = ScriptPlanner([FIRST, at_boundary, at_boundary])
    engine = ExplorationEngine(planner, ScriptWorker(), lineage_archive_dir=tmp_path)
    result = engine.run(ObjectiveSpec(
        SPEC.objective, core_compat=True, constraints=RunConstraints(max_rounds=round_limit),
    ))
    assert result.run_id and result.run_id == result.state.run_id
    assert len(planner.states) == round_limit
    assert [s.intent_id for s in result.state.summaries] == ["one", "two"]
    assert engine.last_lineage_archive_error is None
    chain = [(result.run_id, 2), (result.run_id, 4)]
    assert observed == [chain[:1], chain][:round_limit - 1]
    _assert_chain(tmp_path, result.run_id)


@pytest.mark.skipif(not private_files.platform_supported(), reason="private checkpoint store")
@pytest.mark.parametrize("foreign", [False, True], ids=["append", "foreign-scope"])
def test_resume_from_isolated_round_one_snapshot(tmp_path, caplog, foreign):
    writer, pinned, store = _writer(tmp_path)
    live = tmp_path / "run"
    resumed = tmp_path / "resumed"
    private = resumed / "private"
    private.mkdir(parents=True)
    backup = resumed / STORE_NAME

    def snapshot(state):
        with (
            closing(sqlite3.connect(live / "private" / STORE_NAME)) as src,
            closing(sqlite3.connect(backup)) as dest,
        ):
            src.backup(dest)
        for filename in ("lineage_core.sqlite3", "lineage_receipts.jsonl"):
            shutil.copyfile(live / "private" / filename, private / filename)
        return complete(2)

    original = ExplorationEngine(
        ScriptPlanner([FIRST, snapshot]), ScriptWorker(), lineage_archive_dir=live,
    )
    try:
        original.run(SPEC, run_id="run", checkpoint=writer)
    finally:
        writer.shutdown()
        pinned.close()

    with closing(sqlite3.connect(backup)) as db:
        _, generations, states = checkpoint.read_store(db, "run")
    assert generations[-1].round_index == 1
    plan = checkpoint.ResumePlan("run", 1, 2, states)
    db_path = private / "lineage_core.sqlite3"
    log = private / "lineage_receipts.jsonl"
    prefix = log.read_bytes()
    assert len(load_receipts(log)) == 1
    if foreign:
        other = LineageArchiveSink("other", tmp_path / "other")
        other.checkpoint_state(ExplorationState(run_id="other", decisions=(FIRST,)))
        shutil.copyfile(other.db_path, db_path)
    before = db_path.read_bytes()

    worker = ScriptWorker()
    engine = ExplorationEngine(
        ScriptPlanner([SECOND, complete(3)]), worker, lineage_archive_dir=resumed,
    )
    engine.checkpoint_support = CheckpointSupport(store, "run")
    result = engine.run(SPEC, run_id="run", resume=plan)
    assert list(worker.received) == ["two"]
    assert [s.intent_id for s in result.state.summaries] == ["one", "two"]
    if foreign:
        assert "scope mismatch" in engine.last_lineage_archive_error
        assert "lineage archive disabled for run run" in caplog.text
        assert db_path.read_bytes() == before and log.read_bytes() == prefix
        assert verify_lineage_archive(resumed)["ok"] is False
    else:
        assert engine.last_lineage_archive_error is None
        assert log.read_bytes().startswith(prefix)
        _assert_chain(resumed, "run")


@pytest.mark.parametrize("corrupt", [True, False], ids=["corrupt-db", "unwritable-parent"])
def test_archive_fault_is_visible_and_does_not_stop_workers(tmp_path, caplog, corrupt):
    private = tmp_path / "private"
    if corrupt:
        private.mkdir()
        obstacle = private / "lineage_core.sqlite3"
    else:
        # A regular file blocks mkdir even when tests run with elevated privileges.
        obstacle = private
    obstacle.write_bytes(b"preserve me")
    engine = ExplorationEngine(
        ScriptPlanner([FIRST, SECOND, complete(3)]), ScriptWorker(), lineage_archive_dir=tmp_path,
    )
    with caplog.at_level(logging.WARNING, logger="base_harness.engine.runtime"):
        result = engine.run(SPEC, run_id="fault")
    assert [s.intent_id for s in result.state.summaries] == ["one", "two"]
    assert obstacle.read_bytes() == b"preserve me"
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    if corrupt:
        assert engine.last_lineage_archive_error.startswith("open_or_restore:")
        assert any("lineage archive disabled for run fault" in w for w in warnings)
    else:
        assert engine.last_lineage_archive_error.startswith("checkpoint_exit:")
        assert any("checkpoint failed for run fault round 2" in w for w in warnings)
        assert any("final checkpoint failed for run fault" in w for w in warnings)


def test_lineage_direct_reference_and_locked_git_revision():
    root = Path(__file__).resolve().parents[1]
    config = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    url = "https://github.com/ctype-lab/intent-lineage.git"
    assert f"intent-lineage @ git+{url}@v0.8.1" in config["project"]["dependencies"]
    assert config["tool"]["hatch"]["metadata"]["allow-direct-references"] is True
    lock = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))
    package, = [p for p in lock["package"] if p["name"] == "intent-lineage"]
    assert package["version"] == "0.8.1"
    assert package["source"]["git"] == f"{url}?tag=v0.8.1#daa31b7490d3809181ff3e31e86223f9e5f665f8"
