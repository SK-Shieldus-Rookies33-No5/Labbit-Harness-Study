"""Check the four host exports against frozen publications in detached SQLite."""

import csv
import hashlib
import io
import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest
from test_approval_publication_roundtrip import _build_public_copies

from base_harness.engine import RunOperationResult
from base_harness.errors import RevisionReadError
from base_harness.original_receipts import encode_receipt, receipt_message
from base_harness.report.exporter import (
    DefaultRunExporter,
    ExportError,
    render_report_json,
)
from base_harness.report.reporter import REPORT_REVISION_SCHEMA_VERSION, ReportRevisionResult
from base_harness.report.revision_export import export_report_revision
from base_harness.report.revision_view import load_revision_view
from base_harness.run_db import NAME, RunDB
from base_harness.settlement import Criteria, SettlementStore
from base_harness.types import (
    AssurancePolicy,
    EngineRunResult,
    EngineStopReason,
    EvidenceSnapshot,
    ExplorationState,
    ExportFormat,
    Finding,
    ObjectiveSpec,
    RevalidationStatus,
    RunLifecycleStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

_RUN = "synthetic-export"
_NAMES = ("run.vulnerabilities.csv", "run.evidence.zip", "run-report.json", "run-report.md")
_FILES = dict(zip(DefaultRunExporter.DEFAULT_FORMATS, _NAMES, strict=True))
_WHEN = "2026-11-29T02:00:00Z"


def _result(number, *, run=_RUN, settlement=None, database=None):
    status = RevalidationStatus.NOT_RUN if number == 1 else RevalidationStatus.REFUTED
    ids = tuple(f"snapshot-{number}-{i}" for i in range(number))
    finding = Finding("sample", Verdict.FAIL, f"fixture {number}", "local-sample", "fixed fixture")
    vuln = VulnerabilityRecord(
        "finding",
        run,
        "intent",
        "worker",
        finding,
        VulnerabilityStatus.OPEN,
        status,
        ids,
    )
    snapshots = tuple(
        EvidenceSnapshot(sid, run, "intent", "worker", sid, sid, "sample", "local-sample")
        for sid in ids
    )
    return EngineRunResult(
        run,
        ObjectiveSpec("Fixed objective"),
        RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED,
        ExplorationState(run_id=run, final_synthesis=f"generation {number}"),
        vulnerabilities=(vuln,),
        evidence_snapshots=snapshots,
        reports={} if database is None else {"run_db": str(database)},
        settlement=settlement,
        ended_at=_WHEN,
    )


def _revision(result, number):
    return ReportRevisionResult(result, number, "", "", "", "", "")


def _encoded(result, number, *, reference=None):
    doc = json.loads(render_report_json(result))
    if number:
        doc.update(schema_version=REPORT_REVISION_SCHEMA_VERSION, revision=number)
    if reference is not None:
        doc["original_evidence"] = reference
    if number:
        header = (
            f"# 반복 탐색 상세 보안 보고서\n\n"
            f"| 실행 ID | `{result.run_id}` |\n| 개정 번호 | {number} |\n"
        )
    else:
        header = f"# 반복 탐색 보고서\n\n- **실행 ID:** `{result.run_id}`\n"
    markdown = header + f"\n- **목표 결과:** `incomplete`\n\nPublished fixture {number}.\n"
    return json.dumps(doc, ensure_ascii=False, indent=1).encode() + b"\n", markdown.encode()


def _meta(run, number):
    return {"run_id": run, "revision": number, "created_at": _WHEN, "note": f"fixture {number}"}


def _archive(tmp_path, with_ledger=True, reference=None):
    original = tmp_path / "source"
    original.mkdir()
    writer = RunDB(original / NAME)
    writer.initialize(_RUN)
    decision = None
    if with_ledger:
        ledger = SettlementStore(writer.path)
        ledger.start(_RUN, Criteria())
        decision = ledger.settle(_RUN, "completed", "planner_completed")
    documents = {}
    for number in range(3):
        result = _result(number, settlement=decision)
        documents[number] = _encoded(result, number, reference=reference)
        writer.publish(
            _RUN,
            number,
            _meta(_RUN, number),
            *documents[number],
            previous=number - 1 if number else None,
        )
    target = tmp_path / "detached"
    target.mkdir()
    path = target / NAME
    writer.backup(path)
    shutil.rmtree(original)
    return RunDB(path), documents, decision


def _check_rows(payload, number):
    [row] = list(csv.DictReader(io.StringIO(payload.decode())))
    assert row["run_id"] == _RUN
    assert row["vulnerability_id"] == "finding"
    assert row["verdict"] == "FAIL"
    assert row["revalidation_status"] == ("not_run" if number == 1 else "refuted")
    assert row["snapshot_ids"] == "; ".join(f"snapshot-{number}-{i}" for i in range(number))
    return row


def _check_payload(export, subject, folder, number, stored=None, **kwargs):
    for fmt in DefaultRunExporter.DEFAULT_FORMATS:
        op = export.export_detailed(subject, fmt, folder, **kwargs)
        assert op.format is fmt and op.artifact.format is fmt and op.run_id == _RUN
        path = Path(op.artifact.path)
        assert path.name == _FILES[fmt]
        payload = path.read_bytes()
        assert (op.size_bytes, op.sha256) == (len(payload), hashlib.sha256(payload).hexdigest())
        assert (op.vulnerability_count, op.snapshot_count) == (1, number)
        if fmt is ExportFormat.CSV:
            _check_rows(payload, number)
        elif fmt is ExportFormat.JSON:
            doc = json.loads(payload)
            assert doc["final_synthesis"] == f"generation {number}"
            assert [item["snapshot_id"] for item in doc["evidence_snapshots"]] == [
                f"snapshot-{number}-{i}" for i in range(number)
            ]
            if stored is not None:
                assert payload == stored[0]
        elif fmt is ExportFormat.MARKDOWN:
            if stored is not None:
                assert payload == stored[1]
            else:
                assert f"generation {number}".encode() in payload
        else:
            with ZipFile(io.BytesIO(payload)) as archive:
                manifest = json.loads(archive.read("manifest.json"))
                assert (manifest["vulnerability_count"], manifest["snapshot_count"]) == (1, number)
                assert manifest["objective_outcome"] == "incomplete"
                assert _check_rows(archive.read("vulnerabilities.csv"), number)
                [vuln] = json.loads(archive.read("vulnerabilities.json"))
                assert vuln["finding"]["verdict"] == "FAIL"
                assert vuln["revalidation_status"] == ("not_run" if number == 1 else "refuted")
                entries = archive.namelist()
                expected = [
                    "vulnerabilities.csv",
                    "vulnerabilities.json",
                    "vulnerabilities/0001_finding.json",
                    *(f"evidence/{i + 1:04d}_snapshot-{number}-{i}.json" for i in range(number)),
                    "manifest.json",
                ]
                assert entries == expected and op.members == tuple(entries)
                assert [m["arcname"] for m in manifest["members"]] == expected[:-1]
                for member in manifest["members"]:
                    body = archive.read(member["arcname"])
                    assert member["size_bytes"] == len(body)
                    assert member["sha256"] == hashlib.sha256(body).hexdigest()
                    if member["kind"] == "evidence_snapshot":
                        assert json.loads(body)["snapshot_id"] == member["record_id"]
        if fmt is not ExportFormat.EVIDENCE_ZIP:
            assert op.members == ()


@pytest.mark.parametrize("with_ledger", (True, False))
def test_selected_and_latest_exports_use_one_publication_for_all_formats(tmp_path, with_ledger):
    archive, frozen, decision = _archive(tmp_path, with_ledger)
    # Deliberately leave stale in-memory rows on the selected and unpinned results.
    base = _result(4, settlement=decision, database=archive.path)
    exporter = DefaultRunExporter()
    _check_payload(exporter, _revision(base, 0), tmp_path / "zero", 0, frozen[0])
    _check_payload(exporter, _revision(base, 1), tmp_path / "selected", 1, frozen[1])
    _check_payload(
        exporter, RunOperationResult(base, _revision(base, 1)), tmp_path / "nested", 1, frozen[1]
    )
    _check_payload(exporter, base, tmp_path / "latest", 2, frozen[2])
    # A duck-typed wrapper carries an EngineRunResult but does not pin a revision.
    duck = SimpleNamespace(revised_result=base, revision=0)
    _check_payload(exporter, duck, tmp_path / "duck", 2, frozen[2])
    if with_ledger:
        historic = archive.result(_RUN, revision=1)
        assert len(historic.evidence_snapshots) == 1
        _check_payload(exporter, historic, tmp_path / "plain-historical", 2, frozen[2])


def test_resolver_override_and_memory_exports_use_the_chosen_in_memory_result(
    tmp_path, monkeypatch
):
    archive, frozen, _ = _archive(tmp_path)
    base = _result(2, database=archive.path)
    wrapper = _revision(base, 1)
    noop = DefaultRunExporter(result_resolver=lambda result: result)
    _check_payload(noop, wrapper, tmp_path / "same", 1, frozen[1])

    copied = DefaultRunExporter(result_resolver=replace)
    _check_payload(copied, wrapper, tmp_path / "copied", 1, frozen[1])

    def forbidden(*args, **kwargs):
        pytest.fail("in-memory replacement opened the publication database")

    monkeypatch.setattr(RunDB, "connect", forbidden)
    changed = _result(3, database=archive.path)

    def resolve(result):
        assert result is base
        return changed

    exporter = DefaultRunExporter(result_resolver=resolve)
    with pytest.raises(ExportError, match="draft"):
        exporter.export_detailed(wrapper, "json", tmp_path / "resolver")
    explicit = _result(4, database=archive.path)
    exporter = DefaultRunExporter(result_resolver=forbidden)
    with pytest.raises(ExportError, match="draft"):
        exporter.export_detailed(
            wrapper, "markdown", tmp_path / "override", revised_result=explicit
        )
    _check_payload(exporter, _result(1), tmp_path / "memory-draft", 4,
                   revised_result=replace(explicit, reports={}))
    _check_payload(DefaultRunExporter(), _revision(_result(1), 8), tmp_path / "memory", 1)
    with pytest.raises(ExportError, match="does not match"):
        exporter.export_detailed(
            wrapper, "csv", tmp_path / "other-run", revised_result=_result(1, run="foreign")
        )


@pytest.mark.parametrize(
    "failure", ["missing", "decision", "nested-source", "nested-run", "boolean"]
)
def test_export_failure_preserves_existing_targets_and_does_not_create_new_ones(tmp_path, failure):
    archive, _, _ = _archive(tmp_path)
    base = _result(2, database=archive.path)
    subject = _revision(base, 1)
    with closing(sqlite3.connect(archive.path)) as db, db:
        if failure == "missing":
            db.execute("DELETE FROM public_reports WHERE revision=1")
        elif failure == "decision":
            db.execute("DELETE FROM decisions")
        elif failure == "nested-source":
            subject = RunOperationResult(base, _revision(_result(1, database=tmp_path / NAME), 1))
        elif failure == "nested-run":
            subject = RunOperationResult(
                base, _revision(_result(1, run="foreign", database=archive.path), 1)
            )
        elif failure == "boolean":
            subject = _revision(base, True)
    destination = tmp_path / "existing"
    destination.mkdir()
    missing = tmp_path / "absent"
    exporter = DefaultRunExporter(result_resolver=replace)
    for fmt, name in _FILES.items():
        sentinel = f"unchanged {name}".encode()
        target = destination / name
        target.write_bytes(sentinel)
        before = (target.stat().st_mtime_ns, hashlib.sha256(sentinel).hexdigest())
        for folder in (missing, destination):
            with pytest.raises(ExportError):
                exporter.export_detailed(subject, fmt, folder)
        assert not missing.exists()
        assert target.read_bytes() == sentinel
        assert (
            target.stat().st_mtime_ns,
            hashlib.sha256(target.read_bytes()).hexdigest(),
        ) == before


@pytest.mark.parametrize("explicit", (False, True))
def test_publication_committed_after_head_selection_cannot_mix_generations(
    tmp_path, monkeypatch, explicit
):
    from base_harness import run_db

    archive, frozen, decision = _archive(tmp_path)
    new_doc = _encoded(_result(3, settlement=decision), 3)
    real_head = run_db.archive_revision_head
    observed = []
    source = _result(4, settlement=decision, database=archive.path)
    subject = _revision(source, 1) if explicit else source
    with closing(sqlite3.connect(archive.path)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        with writer:
            writer.execute("UPDATE archive SET ended_at='establish-wal'")

        def publish_after_head(db, run):
            run, head = real_head(db, run)
            observed.append((head, db.in_transaction))
            if head == 2:
                with writer:
                    writer.execute(
                        "INSERT INTO public_reports VALUES(3,?,?,?)",
                        (json.dumps(_meta(_RUN, 3)), *new_doc),
                    )
                    writer.execute("UPDATE archive SET head=3")
            return run, head

        with monkeypatch.context() as patch:
            patch.setattr(run_db, "archive_revision_head", publish_after_head)
            op = DefaultRunExporter().export_detailed(subject, "json", tmp_path / "while-writing")
    selected = 1 if explicit else 2
    assert observed == [(2, True)]
    assert op.snapshot_count == selected
    assert Path(op.artifact.path).read_bytes() == frozen[selected][0]
    _check_payload(DefaultRunExporter(), source, tmp_path / "stable", 3, new_doc)


def test_host_copy_preserves_signed_reference_while_trace_still_needs_the_key(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    token = b"synthetic-token!"
    reference = {
        "status": "receipt_verified",
        "ids": [encode_receipt(token, key.sign(receipt_message(_RUN, token)))],
    }
    archive, frozen, _ = _archive(tmp_path, reference=reference)
    wrapped = _revision(_result(9, database=archive.path), 1)
    _check_payload(DefaultRunExporter(), wrapped, tmp_path / "host", 1, frozen[1])
    with pytest.raises(RevisionReadError, match="original reference unverifiable"):
        load_revision_view(archive.path.parent, _RUN, 1, None, False)
    doc = load_revision_view(
        archive.path.parent,
        _RUN,
        1,
        None,
        False,
        receipt_public_key=key.public_key().public_bytes_raw(),
    )
    assert doc["report"]["original_evidence"] == reference


def test_approval_publications_export_only_the_selected_document(tmp_path):
    root = tmp_path / "approval"
    root.mkdir()
    copies, first, _, _ = _build_public_copies(root)
    base = _result(1, run=first.run, database=copies[1])
    wrapper = _revision(base, 0)
    exporter = DefaultRunExporter()
    out = tmp_path / "approval-exports"
    for fmt, expected in (("json", first.json_blob), ("markdown", first.markdown_blob)):
        op = exporter.export_detailed(wrapper, fmt, out)
        assert Path(op.artifact.path).read_bytes() == expected
        assert (op.vulnerability_count, op.snapshot_count) == (0, 0)
    for fmt in (ExportFormat.CSV, ExportFormat.EVIDENCE_ZIP):
        target = out / _FILES[fmt]
        target.write_bytes(b"previous")
        with pytest.raises(ExportError, match="approval"):
            exporter.export_detailed(wrapper, fmt, out)
        assert target.read_bytes() == b"previous"


@pytest.mark.parametrize("count", [None, 0, 3])
def test_row_exports_require_published_detail(tmp_path, count):
    result = _result(3)
    rows = tuple(replace(result.vulnerabilities[0], vulnerability_id=f"row-{i}")
                 for i in range(3 if count is None else count))
    result = replace(result, vulnerabilities=rows,
                     evidence_snapshots=() if count == 0 else result.evidence_snapshots)
    source = tmp_path / "source"
    source.mkdir()
    archive = RunDB(source / NAME)
    archive.initialize(_RUN)
    if count is None:
        archive.publish_summary(replace(result, assurance_policy=AssurancePolicy()))
    else:
        archive.publish(_RUN, 0, _meta(_RUN, 0), *_encoded(result, 0), previous=None)
    frozen = archive.report(_RUN, "json", 0)
    archive.backup(tmp_path / NAME)
    shutil.rmtree(source)
    result = _revision(_result(1, database=tmp_path / NAME), 0)
    exporter = DefaultRunExporter()
    doc = exporter.export_detailed(result, "json", tmp_path)
    assert Path(doc.artifact.path).read_bytes() == frozen
    assert (doc.vulnerability_count, doc.snapshot_count) == ((0, 0) if count == 0 else (3, 3))
    if count is None:
        with pytest.raises(RevisionReadError) as error:
            export_report_revision(tmp_path, _RUN, 0, "evidence_zip", 1 << 20, False)
        assert error.value.code == "finding_detail_unavailable"
        assert not (tmp_path / "exports").exists()
    for fmt in (ExportFormat.CSV, ExportFormat.EVIDENCE_ZIP):
        target = tmp_path / _FILES[fmt]
        target.write_bytes(b"previous")
        if count is None:
            with pytest.raises(ExportError, match="detail"):
                exporter.export_detailed(result, fmt, tmp_path)
            assert target.read_bytes() == b"previous"
            continue
        op = exporter.export_detailed(result, fmt, tmp_path)
        assert (op.vulnerability_count, op.snapshot_count) == (count, count)
        if fmt is ExportFormat.CSV:
            assert len(list(csv.DictReader(io.StringIO(target.read_text())))) == count
        else:
            with ZipFile(target) as zipped:
                assert json.loads(zipped.read("manifest.json"))["vulnerability_count"] == count
                assert len(zipped.namelist()) == 3 + 2 * count


def test_operator_correction_keeps_selected_bytes_and_changes_latest_zip_verdict(tmp_path):
    archive, frozen, decision = _archive(tmp_path)
    corrected = SettlementStore(archive.path).correct(
        _RUN, decision["id"], reason="fixed correction", assessment="complete"
    )
    assert not corrected["conflict"]
    with closing(sqlite3.connect(archive.path)) as db:
        frozen_json, frozen_markdown = db.execute(
            "SELECT json,markdown FROM public_reports WHERE revision=3"
        ).fetchone()
    exporter = DefaultRunExporter()
    stale = _result(1, database=archive.path)
    _check_payload(exporter, _revision(stale, 1), tmp_path / "earlier", 1, frozen[1])

    for fmt, expected in (("json", frozen_json), ("markdown", frozen_markdown)):
        op = exporter.export_detailed(stale, fmt, tmp_path / "corrected")
        assert op.snapshot_count == 2
        assert Path(op.artifact.path).read_bytes() == expected
    latest = exporter.export_detailed(stale, "evidence_zip", tmp_path / "corrected")
    with ZipFile(latest.artifact.path) as zipped:
        manifest = json.loads(zipped.read("manifest.json"))
        assert manifest["objective_outcome"] == "achieved"
        assert manifest["snapshot_count"] == 2
        _check_rows(zipped.read("vulnerabilities.csv"), 2)


@pytest.mark.parametrize(
    ("record_owner", "valid"),
    [
        ("worker", True),
        (_RUN, True),
        ("omitted", True),
        ("reference", True),
        ("sibling-worker", False),
        ("foreign-run", False),
        ("foreign-snapshot-run", False),
        ("mismatched-snapshot-worker", False),
        ("missing-snapshot-worker", False),
        ("blank-snapshot-worker", False),
        ("reference-owner-is-source", False),
        ("", False),
        (None, False),
        ({"run_id": "worker"}, False),
    ],
)
def test_published_snapshot_transaction_ownership_shared_by_trace_and_exports(
    tmp_path,
    record_owner,
    valid,
):
    archive, frozen, _ = _archive(tmp_path)
    report = json.loads(frozen[1][0])
    [snapshot] = report["evidence_snapshots"]
    tx = {
        "transaction_id": snapshot["transaction_id"],
        "response": {"status": 200, "body": {"text": "synthetic marker"}},
    }
    snapshot.update(
        masked_transaction=tx,
        field="/response/body/text",
        quote="synthetic marker",
    )
    if record_owner != "omitted":
        tx["run_id"] = record_owner
    if record_owner in ("reference", "reference-owner-is-source"):
        tx["run_id"] = "worker" if record_owner == "reference" else "sibling-worker"
        tx["reference"] = {
            "kind": "read_only_reference",
            "source_worker_run_id": "sibling-worker",
            "source_intent_id": "earlier-intent",
            "source_transaction_id": snapshot["transaction_id"],
        }
    elif record_owner == "foreign-snapshot-run":
        tx["run_id"] = "worker"
        snapshot["run_id"] = "foreign-run"
    elif record_owner == "mismatched-snapshot-worker":
        tx["run_id"] = "worker"
        snapshot["worker_run_id"] = "sibling-worker"
    elif record_owner == "missing-snapshot-worker":
        tx["run_id"] = "worker"
        del snapshot["worker_run_id"]
    elif record_owner == "blank-snapshot-worker":
        tx["run_id"] = snapshot["worker_run_id"] = " "

    payload = json.dumps(report).encode()
    with closing(sqlite3.connect(archive.path)) as db, db:
        db.execute("UPDATE public_reports SET json=? WHERE revision=1", (payload,))

    wrapper = _revision(_result(9, database=archive.path), 1)
    out = tmp_path / "ownership"
    exporter = DefaultRunExporter()
    if valid:
        trace = load_revision_view(archive.path.parent, _RUN, 1, None, False)
        [stored] = trace["report"]["evidence_snapshots"]
        assert stored["run_id"] == _RUN and stored["worker_run_id"] == "worker"
        assert stored["masked_transaction"].get("run_id") == tx.get("run_id")
        assert stored["masked_transaction"].get("reference") == tx.get("reference")
        _check_payload(exporter, wrapper, out, 1, (payload, frozen[1][1]))
    else:
        with pytest.raises(RevisionReadError, match="cross run evidence") as exc:
            load_revision_view(archive.path.parent, _RUN, 1, None, False)
        assert (exc.value.status, exc.value.code) == (500, "cross_run_evidence")
        for fmt in DefaultRunExporter.DEFAULT_FORMATS:
            with pytest.raises(ExportError, match="cross_run_evidence"):
                exporter.export_detailed(wrapper, fmt, out)
        assert not out.exists()


@pytest.mark.parametrize("fmt", list(ExportFormat))
def test_host_export_budget_preserves_previous_file(tmp_path, fmt):
    result = _result(2)
    op = DefaultRunExporter().export_detailed(result, fmt, tmp_path)
    path = Path(op.artifact.path)
    data = path.read_bytes()
    limit = len(data)
    if fmt is ExportFormat.EVIDENCE_ZIP:
        with ZipFile(path) as zipped:
            limit = max(limit, sum(m.file_size for m in zipped.infolist()))
    assert DefaultRunExporter(limit=limit).export_detailed(result, fmt, tmp_path) == op
    path.write_bytes(b"previous")
    with pytest.raises(ExportError, match="too large"):
        DefaultRunExporter(limit=limit - 1).export_detailed(result, fmt, tmp_path)
    assert list(tmp_path.iterdir()) == [path] and path.read_bytes() == b"previous"


@pytest.mark.parametrize("fmt", [ExportFormat.CSV, ExportFormat.EVIDENCE_ZIP])
def test_oversize_record_rejected_before_csv_masking(tmp_path, fmt, monkeypatch):
    from base_harness.report import exporter

    result = _result(1)
    row = result.vulnerabilities[0]
    huge = replace(row, finding=replace(row.finding, title="x" * (2 << 20)))
    result = replace(result, vulnerabilities=(huge,))

    def unexpected(*args):
        pytest.fail("oversized input passed to CSV renderer")

    monkeypatch.setattr(exporter, "_csv_row_for_vulnerability", unexpected)
    with pytest.raises(ExportError, match="too large"):
        DefaultRunExporter(limit=1024).export_detailed(result, fmt, tmp_path)
    assert not list(tmp_path.iterdir())
