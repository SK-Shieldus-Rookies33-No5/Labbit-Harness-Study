"""Restore production publications from a detached, synthetic public archive."""

import json
import shutil
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256

import pytest

from base_harness.app import _write_engine_reports
from base_harness.report.reporter import EvidenceBindingSpec, TrafficReporter
from base_harness.run_db import NAME, RunDB
from base_harness.settlement import Criteria, Rule, SettlementStore
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EvidenceRef,
    EvidenceSnapshot,
    RunResult,
    ToolActivitySummary,
    ToolStatus,
    WorkerExecutionArtifact,
)
from tests.test_reporter import _sample_engine_result

RUN = "fixture-run"
WORKER = "worker-a"
INTENT = "intent-headers"
TARGET = "https://catalog.test/items"
ORIGINAL = "call-original"
EXTRA = "call-extra"
UNBOUND = "snap-worker-a-1"


def cli(path, *args, command="retrospective"):
    return subprocess.run(
        [sys.executable, "-m", "base_harness.run_db_cli", command, str(path), *args],
        cwd=path.parent,
        capture_output=True,
        check=False,
    )


def snapshot(directory):
    return {
        p.name: (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_ctime_ns)
        for p in directory.iterdir()
    }


@pytest.fixture
def publications(tmp_path, monkeypatch):
    source = tmp_path / "original"
    source.mkdir()
    path = source / NAME
    expected = {}
    publish = RunDB.publish

    def capture_publication(self, run, revision, meta, json_bytes, markdown_bytes, *, previous):
        # Record the actual publisher's inputs before SQLite receives them.
        expected[revision] = (json_bytes, markdown_bytes)
        return publish(self, run, revision, meta, json_bytes, markdown_bytes, previous=previous)

    monkeypatch.setattr(RunDB, "publish", capture_publication)
    RunDB(path).initialize(RUN)
    ledger = SettlementStore(path)
    ledger.start(RUN, Criteria((Rule("observations", "csv", columns=("value",)),)))
    decision = ledger.settle(RUN, "completed", "planner_completed")
    result = _sample_engine_result(
        run_id=RUN, worker_run_id=WORKER, intent_id=INTENT, target=TARGET,
        evidence=(EvidenceRef(ORIGINAL),), snapshot_ids=(UNBOUND,),
        snapshots=(EvidenceSnapshot(UNBOUND, RUN, INTENT, WORKER, ORIGINAL, "",
                                    "security-headers", TARGET),),
    )
    summary = replace(
        result.state.summaries[0], tool_calls=2,
        tool_activities=tuple(
            ToolActivitySummary(call, "http_request", ToolStatus.OK, TARGET)
            for call in (ORIGINAL, EXTRA)
        ),
    )
    state = replace(result.state, tool_calls_used=2, summaries=(summary,))
    scope = replace(result.objective.scope, allowed_hosts=("catalog.test:443",))
    worker_result = RunResult(
        run_id=WORKER, task=summary.intent, stop_reason=summary.stop_reason,
        final_text=summary.final_text, findings=summary.findings,
        steps=summary.steps, tool_calls=summary.tool_calls, started_at="", ended_at="",
    )
    artifact = WorkerExecutionArtifact(INTENT, WORKER, worker_result, "", "", summary=summary)
    result = replace(
        result, state=state, settlement=decision, worker_artifacts={INTENT: artifact},
        objective=replace(result.objective, scope=scope),
    )
    with TrafficStore(path) as store:
        for call, status in ((ORIGINAL, 200), (EXTRA, 204)):
            store.append(run_id=RUN, worker_run_id=WORKER, intent_id=INTENT, record={
                "transaction_id": call,
                "request": {"method": "GET", "url": TARGET},
                "response": {"status": status},
                "execution": {"sent_at": "2026-01-01T00:00:00+00:00"},
            })
        _write_engine_reports(result, source)
        reporter = TrafficReporter(store, clock=lambda: datetime(2026, 1, 1, tzinfo=UTC))
        revision = reporter.verify_and_bind(
            result, out_dir=source, auto_discover=False, strict=True,
            bindings_by_vulnerability={"vuln-1": [EvidenceBindingSpec(EXTRA)]},
        )
        assert revision.revision == 1
        assert [(o.transaction_id, o.reason_code) for o in revision.binding_outcomes] == [
            (ORIGINAL, "BOUND"), (EXTRA, "BOUND"),
        ]

    detached = tmp_path / "offline #1"
    detached.mkdir()
    copy = detached / NAME
    shutil.copyfile(path, copy)
    assert {p.name for p in source.iterdir()} == {NAME}
    shutil.rmtree(source)
    return copy, expected, decision["id"]


def test_retrospective_restores_production_baseline_and_enrichment(publications):
    path, expected, decision_id = publications
    before = snapshot(path.parent)
    assert set(expected) == {0, 1}
    for revision in (0, 1):
        proc = cli(path, "--run-id", RUN, "--revision", str(revision))
        assert proc.returncode == 0, proc.stderr
        assert proc.stderr == b""
        view = json.loads(proc.stdout)["retrospective_accounting_view"]
        assert view["archive_shape_status"] == "complete_full_report"
        assert view["positive_finding_status"] == "confirmed_vulnerability_present"
        assert view["is_scope_wide_negative_result"] is False
        provenance = view["provenance"]
        assert provenance["settlement_provenance"]["embedded_decision_id"] == decision_id
        assert provenance["settlement_provenance"]["matches_embedded_settlement"] is True
        assert provenance["input_revision_binding"] == {
            "evaluated_revision": revision,
            "evaluated_json_sha256": sha256(expected[revision][0]).hexdigest(),
            "baseline_rev0_json_sha256": sha256(expected[0][0]).hexdigest(),
        }
        citations = view["citation_accounting"]
        original = citations["original_citations"]
        assert original["original_evidence_refs_count"] == 1
        assert original["original_unbound_citations_count"] == 1 - revision
        assert original["resolved_by_later_revision_count"] == revision
        enrichment = citations["later_enrichment"]
        assert enrichment["added_snapshots_count"] == 2 * revision
        assert enrichment["auto_or_explicit_added_evidence_refs_count"] == revision
        for fmt, body in zip(("json", "md"), expected[revision]):
            export = cli(path, "--revision", str(revision), "--format", fmt, command="export")
            assert export.returncode == 0, export.stderr
            assert export.stdout == body
        doc = json.loads(expected[revision][0])
        finding = doc["vulnerabilities"][0]
        calls = [ORIGINAL, EXTRA] if revision else [ORIGINAL]
        assert [ref["call_id"] for ref in finding["finding"]["evidence"]] == calls
        snapshots = doc["evidence_snapshots"]
        snapshot_ids = [UNBOUND, "snap-worker-a-2", "snap-worker-a-3"] if revision else [UNBOUND]
        assert finding["snapshot_ids"] == snapshot_ids
        assert [s["snapshot_id"] for s in snapshots] == finding["snapshot_ids"]
        assert [s["transaction_id"] for s in snapshots] == (["", ORIGINAL, EXTRA] if revision else [""])
        assert [s["masked_transaction"]["response"]["status"] for s in snapshots[1:]] == (
            [200, 204] if revision else []
        )
        assert snapshot(path.parent) == before


@pytest.mark.parametrize(("run", "revision", "code", "reason"), [
    (RUN, None, 2, b"--revision"),
    (None, "0", 2, b"--run-id"),
    (RUN, "-1", 2, b"expected a number"),
    (RUN, "10000", 2, b"expected a number"),
    (RUN, "2", 1, b"revision_not_found"),
    ("wrong-run", "0", 1, b"revision_identity_mismatch"),
])
def test_invalid_selection_preserves_archive(publications, run, revision, code, reason):
    path, _, _ = publications
    args = []
    if run is not None:
        args += ["--run-id", run]
    if revision is not None:
        args += ["--revision", revision]
    before = snapshot(path.parent)
    proc = cli(path, *args)
    assert proc.returncode == code and not proc.stdout
    assert reason in proc.stderr and b"Traceback" not in proc.stderr
    assert snapshot(path.parent) == before


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_refuses_sidecars_without_writes(publications, suffix):
    path, _, _ = publications
    path.with_name(path.name + suffix).write_bytes(b"untouched")
    before = snapshot(path.parent)
    proc = cli(path, "--run-id", RUN, "--revision", "0")
    assert proc.returncode == 1 and not proc.stdout
    assert proc.stderr == b"run-db: archive_not_offline\n"
    assert snapshot(path.parent) == before


@pytest.mark.parametrize(("data", "reason"), [
    (None, b"revision_not_found"),
    (b"invalid SQLite", b"revision_unreadable"),
])
def test_unreadable_archive_preserved(tmp_path, data, reason):
    path = tmp_path / NAME
    if data is not None:
        path.write_bytes(data)
    before = snapshot(tmp_path)
    proc = cli(path, "--run-id", RUN, "--revision", "0")
    assert proc.returncode == 1 and not proc.stdout
    assert proc.stderr == b"run-db: " + reason + b"\n"
    assert snapshot(tmp_path) == before


def test_refuses_archive_symlink(publications):
    path, _, _ = publications
    alias = path.with_name("alias.sqlite3")
    alias.symlink_to(path.name)
    before = snapshot(path.parent)
    proc = cli(alias, "--run-id", RUN, "--revision", "0")
    assert proc.returncode == 1 and not proc.stdout
    assert proc.stderr == b"run-db: unsafe_revision_path\n"
    assert alias.is_symlink() and alias.readlink().name == path.name
    assert snapshot(path.parent) == before
