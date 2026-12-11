"""BUG-06: synthetic planner echoes must not survive public report publication."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest
from test_engine import _decision_json
from test_reporter import _sample_engine_result, _store, _tx

from base_harness.app import Harness
from base_harness.config import CredentialReference, HarnessConfig
from base_harness.model import ScriptedClient
from base_harness.report.exporter import DefaultRunExporter
from base_harness.report.reporter import EvidenceBindingSpec, TrafficReporter
from base_harness.report.revision_view import load_revision_view
from base_harness.run_db import RunDB
from base_harness.types import ExportFormat, ObjectiveSpec


@pytest.mark.parametrize("managed", [False, True])
def test_short_credentials_in_published_reports(tmp_path: Path, managed: bool) -> None:
    origin = "https://bank.test"
    config = HarnessConfig(
        log_dir=tmp_path,
        login_credentials={
            key: CredentialReference(key, key, password, origin)
            for key, password in (
                ("one", "1"), ("two", "ok"), ("three", 'q"7'), ("four", "comp"),
            )
        },
        xss_login_credentials={"ui": CredentialReference("ui", "ui", "pass", origin)},
        credentials={"pin1": "4821"},
        credential_origins={"pin1": origin},
        enable_labbit_e2e_login=True,
        capture_model_exchanges=False,
    )
    echo = 'Completed comparison looked good, bypassed checks (1, ok, q"7, comp, pass, 4821).'
    masked = (
        "Completed comparison looked good, bypassed checks "
        "([masked], [masked], [masked], [masked], [masked], [masked])."
    )
    planner = ScriptedClient([
        _decision_json("complete", echo, stop_reason="echo: comp/null"),
    ])
    harness = Harness(config, model=ScriptedClient([]), tools=[])
    harness._register_literal_secret("null")
    objective = ObjectiveSpec("Compare 101 records with 4821")
    if managed:
        manager = harness.create_manager(planner_model=planner)
        try:
            result = manager.run(objective, run_id="job-1")
        finally:
            manager.shutdown()
    else:
        result = harness.run_iterative(objective, planner_model=planner)

    archive = RunDB(result.reports["run_db"])
    exporter = DefaultRunExporter()
    exported = {
        fmt: Path(exporter.export(result, fmt, tmp_path / "export").path).read_bytes()
        for fmt in (ExportFormat.JSON, ExportFormat.MARKDOWN)
    }
    # A normal complete decision skips synthesis. Add one to the in-memory revision input.
    revised = replace(result, state=replace(result.state, final_synthesis=f"Final {echo}"))
    harness.update_report(revised, archive.path.parent, note="Reviewed with 4821")
    detached = tmp_path / "detached.sqlite3"
    archive.backup(detached)
    with closing(sqlite3.connect(detached)) as db:
        initial, revision = db.execute(
            "SELECT meta, json, markdown FROM public_reports ORDER BY revision"
        ).fetchall()
    assert initial[1] == exported[ExportFormat.JSON]
    assert initial[2] == exported[ExportFormat.MARKDOWN]
    doc = json.loads(initial[1])
    assert doc["planner_terminal"] == {
        "action": "complete", "proposed_outcome": "achieved", "round_index": 1,
        "summary": masked, "stop_reason": "echo: [masked]/[masked]",
    }
    assert masked in initial[2].decode()
    assert "echo: [masked]/[masked]" in initial[2].decode()
    assert json.loads(revision[0])["note"] == "Reviewed with [masked]"
    assert json.loads(revision[1])["final_synthesis"] == f"Final {masked}"
    assert f"Final {masked}" in revision[2].decode()
    assert "Reviewed with [masked]" in revision[2].decode()
    for meta, raw, markdown in (initial, revision):
        published = json.loads(raw)
        assert published["status"] == "completed"
        assert published["stop_reason"] == "planner_completed"
        assert published["state"]["decisions"][0]["summary"] == masked
        assert published["state"]["decisions"][0]["stop_reason"] == "echo: [masked]/[masked]"
        assert published["objective"]["objective"] == "Compare 101 records with [masked]"
        assert "with 4821" not in meta and b"with 4821" not in raw and b"with 4821" not in markdown


def test_report_masking_keeps_explicit_quote_on_selected_occurrence(tmp_path: Path) -> None:
    body = "repeat comp repeat"
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-1", "/items", body),
        )
        reporter = TrafficReporter(traffic, run_credentials=("comp", "1"))
        spec = EvidenceBindingSpec("tx-1", quote="repeat", quote_start=body.rindex("repeat"))
        revision = reporter(
            _sample_engine_result(), out_dir=tmp_path / "out",
            bindings_by_vulnerability={"vuln-1": [spec]},
        )
    finally:
        traffic.close()
    [snapshot] = revision.result.evidence_snapshots
    assert snapshot.masked_transaction["response"]["body"]["text"] == body
    path = tmp_path / "detached" / "run.sqlite3"
    path.parent.mkdir()
    RunDB(tmp_path / "out" / "run.sqlite3").backup(path)
    doc = json.loads(RunDB(path).report("run-1", "json", 1))
    [published] = doc["evidence_snapshots"]
    assert published["masked_transaction"]["transaction_id"] == "tx-1"
    assert published["masked_transaction"]["response"]["body"]["text"] == "repeat [masked] repeat"
    [citation] = load_revision_view(path.parent, "run-1", 1, "vuln-1", False)["snapshots"]
    assert citation["quote_check"] == "verified"
    assert citation["quote_span"] == {"start": 16, "end": 22, "unit": "codepoint"}
