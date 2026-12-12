"""BUG-06: synthetic planner echoes must not survive public report publication."""

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from threading import Event

import pytest
from test_engine import _decision_json
from test_reporter import _sample_engine_result, _store, _tx

from base_harness.app import Harness, _write_engine_reports
from base_harness.checklist_pdf import ChecklistCatalog, ChecklistItem
from base_harness.config import CredentialReference, HarnessConfig
from base_harness.model import ScriptedClient
from base_harness.report.checklist_matrix import checklist_binding
from base_harness.report.credentials import ReportRedactor
from base_harness.report.exporter import DefaultRunExporter
from base_harness.report.reporter import EvidenceBindingSpec, TrafficReporter
from base_harness.report.revision_view import load_revision_view
from base_harness.run_db import RunDB, verified_revision_decision
from base_harness.settlement import SettlementStore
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


def test_managed_fallback_masks_queued_cancel_and_setup_failure(tmp_path: Path) -> None:
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, capture_model_exchanges=False),
        model=ScriptedClient([]), tools=[], objective_secrets=("Q7z", "crit"),
    )
    manager = harness.create_manager(max_concurrent_runs=1)
    started, release = Event(), Event()

    def fail_setup(_engine):
        started.set()
        assert release.wait(5)
        raise RuntimeError("private detail 4821")

    try:
        # The second credential collides with a fixed ledger reason code.
        harness._register_literal_secret("4821")
        harness._register_literal_secret("criteria")
        objective = ObjectiveSpec("Use 4821 preQ7zpost", metadata={"number": "4821"})
        manager.start_run(objective, run_id="setup", background=True, engine_setup=fail_setup)
        assert started.wait(5)
        manager.start_run(objective, run_id="queued", background=True)
        manager.cancel_run("queued", reason="Stop using 4821")
    finally:
        release.set()
        manager.shutdown()

    for run, status, error in (
        ("queued", "cancelled", "Stop using [masked]"),
        ("setup", "failed", "private engine setup failed"),
    ):
        detached = tmp_path / f"{run}.sqlite3"
        RunDB(tmp_path / run / "run.sqlite3").backup(detached)
        archive = RunDB(detached)
        doc = json.loads(archive.report(run, "json", 0))
        with archive.revision_snapshot(run) as (db, ruleset, head):
            decision = verified_revision_decision(db, run, 0, head, ruleset, doc)
        assert decision["reason"] == doc["settlement"]["reason"] == "criteria_unspecified"
        assert doc["status"] == doc["settlement"]["status"] == status
        assert doc["objective"]["objective"] == "Use [masked] pre[masked]post"
        assert doc["objective"]["metadata"]["number"] == "[masked]"
        assert doc["error"] == error


def test_correction_masks_pin_before_publication_and_report_update(tmp_path: Path) -> None:
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, capture_model_exchanges=False),
        model=ScriptedClient([]), tools=[],
    )
    harness._register_literal_secret("4821")
    result = harness.run_iterative(
        "Review records", planner_model=ScriptedClient([_decision_json("complete", "Done")]),
    )
    run = result.run_id
    archive = RunDB(result.reports["run_db"])
    ledger = SettlementStore(archive.path)
    correction = ledger.correct(
        run, result.settlement["id"], reason="Reviewed with 4821", assessment="incomplete",
        run_credentials=harness._event_secrets(),
    )
    expected = "Reviewed with [masked]"
    assert ledger.correct(
        run, result.settlement["id"], reason=expected, assessment="incomplete",
    ) == correction

    def published(revision: int) -> tuple[bytes, bytes]:
        return archive.report(run, "json", revision), archive.report(run, "markdown", revision)

    original = {1: published(1)}
    harness.update_report(archive.result(run), archive.path.parent)
    original[2] = published(2)
    detached = tmp_path / "detached.sqlite3"
    archive.backup(detached)
    restored = RunDB(detached)
    with restored.revision_snapshot(run) as (db, ruleset, head):
        assert head == 2
        for revision, expected_bytes in original.items():
            raw = restored.report(run, "json", revision)
            markdown = restored.report(run, "markdown", revision)
            assert (raw, markdown) == expected_bytes
            doc = json.loads(raw)
            decision = verified_revision_decision(db, run, revision, head, ruleset, doc)
            assert decision == correction["decision"]
            assert decision["reason"] == doc["settlement"]["reason"] == expected
            if revision == 1:
                assert doc["operator_correction"]["reason"] == expected
            assert expected.encode() in markdown
            assert b"Reviewed with 4821" not in raw and b"Reviewed with 4821" not in markdown


def test_short_pins_preserve_checklist_ids_across_revisions(tmp_path: Path) -> None:
    pins = ("6", "8")
    catalog = ChecklistCatalog(
        "checklist.pdf", "a" * 64, 1, "web",
        tuple(
            ChecklistItem(f"I-{n}", "I", n, f"Item {n}", "", "", "", (1,), "common", True)
            for n in pins
        ),
    )
    result = replace(_sample_engine_result(), checklist=checklist_binding(catalog))
    _write_engine_reports(result, tmp_path, provider_keys=pins, objective_secrets=("6",))
    TrafficReporter(None, run_credentials=pins, objective_secrets=("6",))(result, out_dir=tmp_path)
    detached = tmp_path / "detached.sqlite3"
    RunDB(tmp_path / "run.sqlite3").backup(detached)
    for revision in (0, 1):
        doc = json.loads(RunDB(detached).report(result.run_id, "json", revision))
        assert [row["item_id"] for row in doc["checklist_matrix"]["rows"]] == ["I-6", "I-8"]
        items = doc["checklist"]["items"]
        assert [item["number"] for item in items] == ["6", "8"]
        assert [item["title"] for item in items] == ["Item [masked]", "Item [masked]"]


def test_settlement_is_structural_and_existing_mask_is_preserved() -> None:
    redactor = ReportRedactor(("masked", "6"))
    text = "Already [masked], then masked and 6"
    expected = "Already [masked], then [masked] and [masked]"
    result = replace(_sample_engine_result(), settlement={"id": "decision-6", "reason": text})
    public = redactor.mask(result)
    assert public.settlement == {"id": "decision-6", "reason": text}
    assert redactor.mask(text) == expected
    assert redactor.mask(expected) == expected
    assert redactor.public_offset(text, len(text)) == len(expected)
    assert result.settlement["reason"] == text


def test_mapping_references_stay_intact_beside_redacted_evidence() -> None:
    refs = {"id": "A-6", "check": "check-6", "row_id": "I-6", "item_ids": ["I-6", "I-8"]}
    row = {**refs, "summary": "Used 6", "evidence": {"reason": "Observed 8"}}
    assert ReportRedactor(("6", "8")).mask(row) == {
        **refs, "summary": "Used [masked]", "evidence": {"reason": "Observed [masked]"},
    }


def test_report_masking_keeps_explicit_quote_on_selected_occurrence(tmp_path: Path) -> None:
    body = "repeat preQ7zpost comp repeat"
    traffic = _store(tmp_path)
    try:
        traffic.append(
            run_id="run-1", intent_id="intent-headers", worker_run_id="worker-a",
            record=_tx("tx-1", "/items", body),
        )
        reporter = TrafficReporter(
            traffic, run_credentials=("comp", "1"), objective_secrets=("Q7z",),
        )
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
    expected = "repeat pre[masked]post [masked] repeat"
    assert published["masked_transaction"]["response"]["body"]["text"] == expected
    [citation] = load_revision_view(path.parent, "run-1", 1, "vuln-1", False)["snapshots"]
    assert citation["quote_check"] == "verified"
    assert citation["quote_span"] == {
        "start": expected.rindex("repeat"), "end": len(expected), "unit": "codepoint",
    }
