"""Offline subprocess tests using synthetic publications and the real archive writer/reader."""

import json
import sqlite3
import subprocess
import sys

import pytest

from base_harness.run_db import RunDB
from base_harness.settlement import Criteria, Rule, SettlementStore


def cli(command, path, *args):
    return subprocess.run(
        [sys.executable, "-m", "base_harness.run_db_cli", command, str(path), *args],
        cwd=path.parent,
        capture_output=True,
    )


@pytest.fixture
def archive(tmp_path):
    path = tmp_path / "portable #1.db"
    writer = RunDB(path)
    writer.initialize("sample")
    writer.append_events(
        [
            {"seq": seq, "event": "step", "round_index": rnd, "run_id": "sample"}
            for seq, rnd in ((9, 1), (2, 0), (5, 1), (6, 2))
        ]
    )
    for n in range(2):
        writer.publish(
            "sample",
            n,
            {"run_id": "sample", "revision": n},
            f'{{ "run_id":"sample", "revision":{n} }}\r\n'.encode(),
            f"# Résumé {n}\r\nno trailing newline".encode(),
            previous=None if n == 0 else 0,
        )
    return path


def snapshot(directory):
    return {
        p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in directory.iterdir() if p.is_file()
    }


@pytest.mark.parametrize("register_ruleset", [False, True])
def test_revisions_and_exact_export(archive, register_ruleset):
    if register_ruleset:
        SettlementStore(archive).start(
            "sample", Criteria((Rule("observations", "csv", columns=("value",)),)),
        )
    before = snapshot(archive.parent)
    proc = cli("revisions", archive)
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == b""
    assert proc.stdout == (
        b'{"current_revision": 1, "revisions": [{"run_id": "sample", "revision": 0}, '
        b'{"run_id": "sample", "revision": 1}]}\n'
    )
    for fmt, content in (
        ("md", "# Résumé 0\r\nno trailing newline".encode()),
        ("json", b'{ "run_id":"sample", "revision":0 }\r\n'),
    ):
        proc = cli("export", archive, "--revision", "0", "--format", fmt)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout == content
    assert cli("export", archive).stdout == b'{ "run_id":"sample", "revision":1 }\r\n'
    assert snapshot(archive.parent) == before


def test_event_pagination(archive):
    before = snapshot(archive.parent)
    cursor = 0
    for expected in (5, 9, None):
        proc = cli("events", archive, "--round", "1", "--limit", "1", "--after", str(cursor))
        assert proc.returncode == 0, proc.stderr
        page = json.loads(proc.stdout)
        assert [r["seq"] for r in page["events"]] == ([] if expected is None else [expected])
        cursor = page["next_after"]
        assert cursor == expected
    assert snapshot(archive.parent) == before


def test_summary_reads_real_settlement(tmp_path):
    path = tmp_path / "summary.db"
    RunDB(path).initialize("sample")
    ledger = SettlementStore(path)
    ledger.start("sample", Criteria((Rule("observations", "csv", columns=("value",)),)))
    assert json.loads(cli("summary", path).stdout)["missing_criteria"] is None
    ledger.settle("sample", "completed", "max_rounds")
    before = snapshot(tmp_path)
    proc = cli("summary", path)
    assert proc.returncode == 0, proc.stderr
    summary = json.loads(proc.stdout)
    assert summary["stop_reason"] == "max_rounds"
    assert summary["objective_outcome"] == "incomplete"
    assert summary["missing_criteria"] == ["observations"]
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize(
    "command,args,code",
    [
        ("export", ["--revision", "2"], 1),
        ("export", ["--revision", "-1"], 2),
        ("export", ["--revision", "other"], 2),
        ("events", ["--limit", "101"], 2),
        ("events", ["--limit", "0"], 2),
    ],
)
def test_invalid_request(archive, command, args, code):
    (archive.parent / "run-report-rev-0002.json").write_bytes(b"never read")
    before = snapshot(archive.parent)
    proc = cli(command, archive, *args)
    assert proc.returncode == code and not proc.stdout
    assert b"Traceback" not in proc.stderr
    assert snapshot(archive.parent) == before


def test_missing_database(tmp_path):
    (tmp_path / "run-report.json").write_bytes(b"not an archive")
    before = snapshot(tmp_path)
    proc = cli("summary", tmp_path / "missing.db")
    assert proc.returncode == 1 and not proc.stdout
    assert snapshot(tmp_path) == before


def test_archive_under_directory_alias(archive):
    alias = archive.parent / "alias"
    alias.symlink_to(archive.parent, target_is_directory=True)
    assert cli("export", alias / archive.name).stdout == cli("export", archive).stdout
    assert cli("revisions", alias / archive.name).returncode == 0


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_sidecar_refused_without_writes(archive, suffix):
    archive.with_name(archive.name + suffix).write_bytes(b"leave intact")
    before = snapshot(archive.parent)
    proc = cli("export", archive)
    assert proc.returncode == 1 and not proc.stdout and b"sidecars" in proc.stderr
    assert snapshot(archive.parent) == before

@pytest.mark.parametrize(
    "damage", ["missing", "unlinked", "wrong_id", "bad_json", "no_run", "diverged"]
)
def test_settled_summary_never_reports_damaged_decision_as_running(tmp_path, damage):
    path = tmp_path / "run.sqlite3"
    archive = RunDB(path)
    archive.initialize("sample")
    ledger = SettlementStore(path)
    ledger.start("sample", Criteria(()))
    decision = ledger.settle("sample", "completed", "max_rounds")
    fixed_json = json.dumps({"run_id": "sample", "settlement": decision}).encode()
    fixed_md = b"# Public decision\n"
    archive.publish(
        "sample", 0, {"run_id": "sample", "revision": 0}, fixed_json, fixed_md, previous=None,
    )
    detached = tmp_path / "detached" / "run.sqlite3"
    detached.parent.mkdir()
    archive.backup(detached)
    path = detached
    archive = RunDB(detached)
    assert archive.report("sample", "json", 0) == fixed_json
    assert archive.report("sample", "markdown", 0) == fixed_md
    assert archive.outcome("sample") == decision
    with sqlite3.connect(path) as db:
        if damage == "missing":
            db.execute("DELETE FROM decisions")
        elif damage == "unlinked":
            db.execute("UPDATE runs SET current=NULL")
        elif damage == "wrong_id":
            db.execute("UPDATE decisions SET body=?", (json.dumps({**decision, "id": "other"}),))
        elif damage == "no_run":
            db.execute("DELETE FROM runs")
        elif damage == "diverged":
            db.execute(
                "UPDATE public_reports SET json=?",
                (json.dumps({"settlement": {**decision, "objective_outcome": "achieved"}}),),
            )
        else:
            db.execute("UPDATE decisions SET body='{'")
    for read in (archive.summary, archive.outcome):
        with pytest.raises(ValueError):
            read("sample")
    proc = cli("summary", path)
    assert proc.returncode == 1 and proc.stdout == b""


def test_capture_graph_review_closes_its_client(tmp_path, monkeypatch):
    import base_harness.capture_graph_review as review_module
    import base_harness.model as model_module
    from base_harness.config import HarnessConfig
    from base_harness.run_db_cli import main

    path = tmp_path / "run.db"
    RunDB(path).initialize("sample")
    closed = []

    class FakeClient:
        def __init__(self, *_a, **_k):
            pass

        def close(self):
            closed.append(True)

    monkeypatch.setattr(model_module, "OpenAICompatClient", FakeClient)
    monkeypatch.setattr(HarnessConfig, "from_env", classmethod(lambda cls, **_k: HarnessConfig()))

    def failing_review(*_a, **_k):
        raise RuntimeError("review failed")

    monkeypatch.setattr(review_module, "review_capture_graph", failing_review)
    with pytest.raises(RuntimeError, match="review failed"):
        main(["capture-graph-review", str(path), "--provider-file", str(tmp_path / "p.json")])
    assert closed == [True]
