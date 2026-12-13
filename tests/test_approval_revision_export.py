import hashlib
import io
import json
import shutil
import sqlite3
from contextlib import closing
from zipfile import ZipFile

import pytest
from test_approval_candidate import _rewrite
from test_approval_publication_roundtrip import _build_public_copies
from test_approval_revision_view import _fixed_item_candidate
from test_run_db_cli import snapshot

from base_harness.engine.manager import RunManager
from base_harness.errors import RevisionReadError
from base_harness.report.revision_export import export_report_revision

_LIMIT = 1 << 20


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


@pytest.fixture(scope="module")
def archives(tmp_path_factory):
    initial, _, correction_id = _fixed_item_candidate()
    doc = json.loads(initial.json_blob)
    decision = doc["settlement"]
    alpha = doc["work_records"]["review-alpha"]
    second = {
        **alpha["evidence"][0]["data"],
        "payload": {"observation": "공개 근거", "resource": "/public/fixture"},
    }
    hash_value = hashlib.sha256(_canonical(second)).hexdigest()
    first_reference = {"key": "evidence-0", "sha256": hash_value}
    alpha["evidence"].insert(0, {**first_reference, "data": second})
    decision["work_items"][0]["evidence"].insert(0, first_reference)
    fixed = _rewrite(initial, document=doc, decision_body=_canonical(decision))
    copies, first, correction, request = _build_public_copies(
        tmp_path_factory.mktemp("approval-trace"), fixed,
    )
    return copies, first, correction, request, correction_id


def _export(path, run, revision=1, fmt="json", limit=_LIMIT):
    return export_report_revision(path.parent, run, revision, fmt, limit, False, archive_path=path)


def _unzip(data):
    with ZipFile(io.BytesIO(data)) as archive:
        return [(name, archive.read(name)) for name in archive.namelist()]


def test_mounted_approval_trace_matches_each_fixed_revision_in_both_copies(archives):
    copies, initial, correction, request, correction_id = archives
    markers = (
        request.note.strip().encode(), json.dumps(request.note.strip())[1:-1].encode(),
        request.subject.encode(), request.nonce, request.nonce.hex().encode(),
    )

    def forbidden(*args):
        pytest.fail("read-only export cannot start an engine")

    for path in copies:
        before = snapshot(path.parent)
        manager = RunManager(forbidden, _revision_export=export_report_revision)
        try:
            assert manager.mount_archive(path) == initial.run
            for revision, fixed, expected_id in (
                (0, initial, initial.decision_id), (1, correction, correction_id),
            ):
                doc = json.loads(fixed.json_blob)
                payload = manager.export_report_revision(initial.run, revision, "json", _LIMIT)
                zipped = manager.export_report_revision(
                    initial.run, revision, "evidence_zip", _LIMIT,
                )
                assert payload == _export(path, initial.run, revision)
                assert zipped == _export(path, initial.run, revision, "evidence_zip")
                trace = json.loads(payload)
                assert trace == {
                    "schema_version": "base-harness-revision-trace-2",
                    "run_id": initial.run, "revision": revision, "decision_revision": revision,
                    "run_loaded": None, "metadata": json.loads(fixed.metadata),
                    "settlement": json.loads(fixed.decision_body),
                    "items": doc["settlement"]["work_items"],
                    "work_records": doc["work_records"],
                    "work_record_refs": doc["work_record_refs"],
                    "reviewed_evidence_supply": json.loads(fixed.frozen_supply),
                }
                assert trace["settlement"]["id"] == trace["metadata"]["decision_id"] == expected_id
                assert trace["reviewed_evidence_supply"]["snapshot"]["status"] == "partial"
                assert {record["revision"] for record in trace["work_records"].values()} == {
                    revision,
                }
                fixed_records = doc["work_records"]
                copies_in_order = [
                    fixed_records["review-alpha"]["evidence"][0],
                    fixed_records["review-alpha"]["evidence"][1],
                    fixed_records["review-beta"]["evidence"][0],
                ]
                members = [("trace.json", payload)]
                for index, copy in enumerate(copies_in_order):
                    canonical = _canonical(copy["data"])
                    assert hashlib.sha256(canonical).hexdigest() == copy["sha256"]
                    members.append((f"evidence/{index:04d}.json", canonical))
                assert _unzip(zipped) == members
                assert all(marker not in contents for _, contents in members for marker in markers)
        finally:
            manager.shutdown()
        assert snapshot(path.parent) == before


def _assert_error(path, run, *, revision=1, fmt="json", limit=_LIMIT, status, code):
    before = snapshot(path.parent)
    with pytest.raises(RevisionReadError) as error:
        _export(path, run, revision, fmt, limit)
    assert (error.value.status, error.value.code) == (status, code)
    assert snapshot(path.parent) == before


def test_approval_trace_limits_selected_input_final_output_and_uncompressed_zip(archives, tmp_path):
    copies, initial, correction, _, _ = archives
    path = tmp_path / "approval.db"
    shutil.copyfile(copies[1], path)
    expected = _export(path, initial.run)
    evidence_zip = _export(path, initial.run, fmt="evidence_zip")
    expanded = sum(len(contents) for _, contents in _unzip(evidence_zip))
    assert len(expected) > len(correction.json_blob)
    assert expanded > max(len(evidence_zip), len(correction.json_blob), len(expected))

    assert _export(path, initial.run, limit=len(expected)) == expected
    _assert_error(path, initial.run, limit=len(expected) - 1, status=413, code="export_too_large")
    assert _export(path, initial.run, fmt="evidence_zip", limit=expanded) == evidence_zip
    _assert_error(
        path, initial.run, fmt="evidence_zip", limit=expanded - 1,
        status=413, code="export_too_large",
    )

    def pad_report(revision, data):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "UPDATE public_reports SET json=?,"
                "meta=json_set(meta,'$.json_sha256',?) WHERE revision=?",
                (data, hashlib.sha256(data).hexdigest(), revision),
            )

    parent = initial.json_blob + b" " * expanded
    pad_report(0, parent)
    assert _export(path, initial.run, limit=len(expected)) == expected
    selected = correction.json_blob + b" " * expanded
    pad_report(1, selected)
    assert _export(path, initial.run, limit=len(selected))
    _assert_error(path, initial.run, limit=len(selected) - 1, status=413, code="export_too_large")


@pytest.mark.parametrize(("sql", "revision", "status", "code"), [
    ("SELECT 1", 2, 404, "revision_not_found"),
    ("DELETE FROM decisions WHERE parent<>''", 1, 422, "revision_unreadable"),
    ("DELETE FROM decisions WHERE parent<>''", 2, 404, "revision_not_found"),
    ("DELETE FROM decisions WHERE parent=''", 1, 422, "revision_unreadable"),
    ("DELETE FROM traffic_entries", 0, 422, "revision_unreadable"),
    # The paired Markdown uses the 128 MiB stored-report limit (11f6e0e).
    # A bad hash just over the former 32 MiB cap is now a validation failure.
    ("UPDATE public_reports SET markdown=zeroblob(33554433) WHERE revision=1",
     1, 422, "revision_unreadable"),
    ("UPDATE public_reports SET markdown=zeroblob(134217729) WHERE revision=1",
     1, 413, "export_too_large"),
    ("UPDATE public_reports SET meta='{}',json=zeroblob(33554433) WHERE revision=1",
     1, 413, "export_too_large"),
    ("UPDATE archive SET version=99", 1, 422, "revision_schema_unsupported"),
])
def test_approval_trace_structural_error_precedence(
    archives, tmp_path, sql, revision, status, code,
):
    copies, initial, _, _, _ = archives
    path = tmp_path / "approval.db"
    shutil.copyfile(copies[1], path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(sql)
    for fmt in ("json", "evidence_zip"):
        _assert_error(path, initial.run, revision=revision, fmt=fmt, status=status, code=code)


def test_approval_trace_direct_export_keeps_existing_attachment_location(archives, tmp_path):
    copies, initial, _, _, _ = archives
    path = tmp_path / "run.sqlite3"
    shutil.copyfile(copies[1], path)
    before = path.read_bytes()
    for fmt, suffix in (("json", "json"), ("evidence_zip", "evidence.zip")):
        data = export_report_revision(tmp_path, initial.run, 1, fmt, _LIMIT, False)
        file = tmp_path / "exports" / "rev-0001" / f"{initial.run}.rev-0001.{suffix}"
        assert file.read_bytes() == data == _export(path, initial.run, fmt=fmt)
    assert path.read_bytes() == before


def test_approval_trace_uses_one_snapshot_across_selected_and_parent(
    archives, tmp_path, monkeypatch,
):
    from base_harness.report import approval_revision_read

    copies, initial, _, _, _ = archives
    path = tmp_path / "trace.db"
    shutil.copyfile(copies[1], path)
    expected = _export(path, initial.run, fmt="evidence_zip")
    read_report = approval_revision_read._report
    with closing(sqlite3.connect(path)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        with writer:
            writer.execute("UPDATE archive SET ended_at='warm trace WAL'")
        after_writer = None

        def change_after_selected_read(db, run, revision, limit):
            nonlocal after_writer
            publication = read_report(db, run, revision, limit)
            if revision == 1:
                with writer:
                    writer.execute("DELETE FROM decisions WHERE parent=''")
                after_writer = snapshot(tmp_path)
            return publication

        with monkeypatch.context() as patch:
            patch.setattr(approval_revision_read, "_report", change_after_selected_read)
            assert _export(path, initial.run, fmt="evidence_zip") == expected
        assert after_writer is not None and snapshot(tmp_path) == after_writer
        _assert_error(path, initial.run, status=422, code="revision_unreadable")
