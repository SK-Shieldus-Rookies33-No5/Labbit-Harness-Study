"""Synthetic publications and HTTP acceptance for the read-only Artex report tab."""

import json
import shutil
import sys
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from sqlite3 import connect
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright.sync_api import expect, sync_playwright
from test_read_runs import (
    GATEWAY_READY,
    UI_BUILT,
    artex_service,
    audit_codes,
    listening,
    read_service,
    request,
    snapshot,
    web_service,
)
from test_reporter_workflow import ScriptedEngine

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.engine import RunManager
from base_harness.original_receipts import encode_receipt, receipt_message
from base_harness.read_runs import _read_portable_attachment
from base_harness.run_db import NAME, RunDB
from base_harness.server.api import RunManagerProtocol
from base_harness.server.readonly import LocalReadOnlyRunServer
from base_harness.settlement import Criteria, SettlementStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
)

RUN = "report-case"
OTHER = "second-report"
LEGACY = "legacy-case"
BASE = f"/runs/{RUN}/report/revisions"


def archive_reports(directory, canary="http://127.0.0.1:1"):
    root = directory / "read"
    root.mkdir()
    author = directory / "publisher"
    mount = directory / "reports.db"
    published = {RUN: {}}
    for run_id, name in ((RUN, "과거 보고서 표본"), (OTHER, "다른 실행 보고서")):
        source = author / run_id
        source.mkdir(parents=True)
        writer = RunDB(source / NAME)
        writer.initialize(run_id)
        ledger = SettlementStore(writer.path)
        ledger.start(run_id, Criteria())
        decision = ledger.settle(run_id, "completed", "planner_completed")
        assert decision["objective_outcome"] == "incomplete"
        report = {
            "schema_version": "base-harness-export-1",
            "run_id": run_id,
            "objective": {"objective": name},
            "status": "completed",
            "stop_reason": "planner_completed",
            "objective_outcome": "incomplete",
            "state": {"run_id": run_id},
            "settlement": decision,
            "vulnerabilities": [],
            "evidence_snapshots": [],
        }
        original_json = json.dumps(report, ensure_ascii=False, indent=1).encode() + b"\n"
        original_markdown = (
            f"# 반복 탐색 보고서\n\n- **실행 ID:** `{run_id}`\n"
            f"- **목표 결과:** `incomplete`\n\n## {name}\n\n"
            "| 표본 | 내용 |\n| --- | --- |\n| 행 | 값 |\n\n"
            "- 목록 표본\n\n```text\n코드 표본\n```\n\n"
            f"![이미지 대체 텍스트]({canary}/markdown-image)\n\n"
            f"[외부 링크 텍스트]({canary}/markdown-link)\n\n"
            f'<iframe src="{canary}/raw-frame"></iframe>\n\n'
            f'<img src="{canary}/raw-image" />\n'
        ).encode()
        writer.publish(
            run_id,
            0,
            {"run_id": run_id, "revision": 0},
            original_json,
            original_markdown,
            previous=None,
        )
        if run_id == RUN:
            published[RUN][0] = {"json": original_json, "markdown": original_markdown}
            corrected = ledger.correct(
                run_id, decision["id"], reason="독립 비교용 정정", assessment="complete"
            )
            assert corrected["decision"]["objective_outcome"] == "achieved"
            # Capture correction writer BLOBs before copying the archive to the reader.
            with closing(connect(writer.path)) as db:
                corrected_json, corrected_md = db.execute(
                    "SELECT json, markdown FROM public_reports WHERE revision=1"
                ).fetchone()
            published[RUN][1] = {"json": corrected_json, "markdown": corrected_md}
            writer.backup(mount)
        else:
            (root / run_id).mkdir()
            writer.backup(root / run_id / NAME)
    author.rename(directory / "isolated-publisher")
    (root / "pending-case").mkdir()
    RunDB(root / "pending-case" / NAME).initialize("pending-case")
    write_legacy(root, LEGACY)
    published.update(archive_publisher_variants(directory, root))
    return root, mount, published


def archive_publisher_variants(directory, root):
    source = directory / "other-publishers"
    harness = Harness(HarnessConfig(log_dir=source), model=object(), tools=())
    manager = harness.create_manager()
    manager._factory = lambda _spec, path: ScriptedEngine(path)
    try:
        manager.run(ObjectiveSpec("후속 리비전 표본"), run_id="reporter-case")
        manager.update_report("reporter-case", note="후속 보고서", auto_discover=False)
    finally:
        manager.shutdown()

    run_id = "fallback-case"
    (source / run_id).mkdir()
    writer = RunDB(source / run_id / NAME)
    writer.initialize(run_id)
    ledger = SettlementStore(writer.path)
    ledger.start(run_id, Criteria())
    status, reason = RunLifecycleStatus.FAILED, EngineStopReason.WORKER_FAILED
    decision = ledger.settle(run_id, status.value, reason.value)
    writer.publish_summary(
        EngineRunResult(
            run_id=run_id,
            objective=ObjectiveSpec("대체 보고서 표본"),
            status=status,
            stop_reason=reason,
            state=ExplorationState(run_id=run_id),
            settlement=decision,
        )
    )
    published = {}
    for run_id, revisions in (("reporter-case", [0, 1]), ("fallback-case", [0])):
        database = source / run_id / NAME
        with closing(connect(database)) as db:
            rows = db.execute(
                "SELECT revision, json, markdown FROM public_reports ORDER BY revision"
            ).fetchall()
        assert [number for number, _, _ in rows] == revisions
        published[run_id] = {
            number: {"json": report, "markdown": markdown} for number, report, markdown in rows
        }
        (root / run_id).mkdir()
        RunDB(database).backup(root / run_id / NAME)
    return published


def write_legacy(root, run_id):
    revisions = root / run_id / "revisions"
    revisions.mkdir(parents=True)
    name = "run-report-rev-0001.json"
    (revisions / "report.history.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "run_id": run_id,
                "revisions": [{"run_id": run_id, "revision": 1, "json_path": name}],
            }
        )
    )
    archived = revisions / name
    archived.write_text(
        json.dumps(
            {
                "schema_version": "base-harness-report-rev-1",
                "run_id": run_id,
                "revision": 1,
                "note": "보관된 구조화 기록",
                "vulnerabilities": [
                    {
                        "run_id": run_id,
                        "vulnerability_id": "legacy-item",
                        "worker_run_id": "fixture-worker",
                        "intent_id": "fixture-intent",
                        "finding": {"verdict": "review"},
                        "snapshot_ids": [],
                    }
                ],
                "evidence_snapshots": [],
            }
        )
    )
    return archived


_READ_RUNS_ENTRY = """
import os
import sys
sys.modules['fcntl'] = None
if sys.argv.pop(1) == 'without-directories':
    for flag in ('O_DIRECTORY', 'O_NOFOLLOW', 'O_NONBLOCK'):
        vars(os).pop(flag, None)
    os.supports_dir_fd = set()
from base_harness.read_runs import main
raise SystemExit(main())
"""


def portable_reader(root, *args, keep_directory_reads=False):
    mode = "without-locking" if keep_directory_reads else "without-directories"
    command = [sys.executable, "-c", _READ_RUNS_ENTRY, mode]
    return listening([*command, "--out-dir", str(root), "--port", "0", *args], cwd=root)


def _publish_original_reference(source, run_id, reference, markdown_reference):
    writer = RunDB(source)
    writer.initialize(run_id)
    ledger = SettlementStore(source)
    ledger.start(run_id, Criteria())
    decision = ledger.settle(run_id, "completed", "planner_completed")
    doc = {
        "schema_version": "base-harness-export-1",
        "run_id": run_id,
        "objective": {"objective": "Detached report fixture"},
        "status": "completed",
        "stop_reason": "planner_completed",
        "state": {"run_id": run_id},
        "settlement": decision,
        "vulnerabilities": [],
        "evidence_snapshots": [],
    }
    md = f"# 반복 탐색 보고서\n\n- **실행 ID:** `{run_id}`\n"
    first = json.dumps(doc).encode() + b"\n"
    writer.publish(run_id, 0, {"run_id": run_id, "revision": 0}, first, md.encode(), previous=None)
    doc.update(
        schema_version="base-harness-report-rev-1",
        revision=1,
        original_evidence=reference,
    )
    report = json.dumps(doc, indent=1).encode() + b"\n"
    markdown = (
        f"# 반복 탐색 상세 보안 보고서\n\n| 실행 ID | `{run_id}` |\n"
        f"| 개정 번호 | 1 |\n| 별도 보관 원본 참조 | {markdown_reference} |\n"
    ).encode()
    writer.publish(
        run_id, 1, {"run_id": run_id, "revision": 1}, report, markdown, previous=0,
    )
    return {"json": report, "markdown": markdown}


def _copy_publication(source, root, run_id):
    path = root / run_id / NAME
    path.parent.mkdir()
    shutil.copyfile(source, path)
    return path


@pytest.mark.parametrize("mode", ["native", "without-locking", "without-directories"])
def test_detached_reports_with_original_references(tmp_path, mode):
    root = tmp_path / "read"
    root.mkdir()
    key = Ed25519PrivateKey.generate()
    token = bytes(range(16))
    signed = encode_receipt(token, key.sign(receipt_message(RUN, token)))
    source = tmp_path / "publisher.sqlite3"
    expected = _publish_original_reference(
        source, RUN, {"status": "receipt_verified", "ids": [signed]}, f"`{signed}`"
    )
    mount = tmp_path / "detached # report.sqlite3"
    source.rename(mount)
    reason_source = tmp_path / "reason.sqlite3"
    declared = "reason-case"
    reason_bytes = _publish_original_reference(
        reason_source, declared,
        {"status": "unavailable", "ids": [], "reason": "already_masked"}, "already_masked",
    )
    _copy_publication(reason_source, root, declared)
    mismatched = root / "mismatched-markdown"
    mismatched.mkdir()
    _publish_original_reference(
        mismatched / NAME, mismatched.name,
        {"status": "unavailable", "ids": [], "reason": "already_masked"}, "stored_copy",
    )
    foreign = root / "foreign-receipt"
    foreign.mkdir()
    _publish_original_reference(
        foreign / NAME, foreign.name,
        {"status": "receipt_verified", "ids": [signed]}, f"`{signed}`",
    )
    forged = root / "forged-receipt"
    forged.mkdir()
    signature = key.sign(receipt_message(forged.name, token))
    forged_id = encode_receipt(token, bytes([signature[0] ^ 1]) + signature[1:])
    _publish_original_reference(
        forged / NAME, forged.name,
        {"status": "receipt_verified", "ids": [forged_id]}, f"`{forged_id}`",
    )
    pending = root / "pending-case"
    pending.mkdir()
    RunDB(pending / NAME).initialize("pending-case")
    write_legacy(root, LEGACY)
    before = snapshot(tmp_path)
    portable = mode == "without-directories"
    serve = read_service if mode == "native" else portable_reader
    options = {"keep_directory_reads": not portable} if serve is portable_reader else {}
    public_key = key.public_key().public_bytes_raw().hex()
    args = ("--mount", str(mount), "--receipt-public-key", public_key)
    with (
        serve(root, *args, **options) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        for run_id, formats in ((RUN, expected), (declared, reason_bytes)):
            path = f"/runs/{run_id}/report/revisions"
            response = client.get(path)
            assert response.status_code == 200, response.text
            listing = response.json()
            assert listing.get("latest_only", False) is portable
            numbers = [row["revision"] for row in listing["revisions"]]
            assert numbers == ([1] if portable else [0, 1])
            assert all(row["readable"] is None for row in listing["revisions"])
            for fmt, content in formats.items():
                response = client.get(f"{path}/1/published/{fmt}")
                assert response.status_code == 200, response.text
                assert response.content == content
                if fmt == "json":
                    mime, suffix = "application/json", "json"
                else:
                    mime, suffix = "text/markdown", "md"
                assert response.headers["content-type"] == f"{mime}; charset=utf-8"
                assert response.headers["content-disposition"] == (
                    f'attachment; filename="{run_id}.rev-0001.{suffix}"'
                )
            detail = client.get(f"{path}/1")
            assert detail.status_code == (501 if portable else 200)
            if portable:
                assert detail.json()["error"]["code"] == "revision_unavailable"
        assert client.get("/runs/pending-case/report/revisions").json()["revisions"] == []
        legacy = client.get(f"/runs/{LEGACY}/report/revisions")
        assert legacy.status_code == (501 if portable else 200)
        if portable:
            assert legacy.json()["error"]["code"] == "revision_unavailable"
        invalid = client.get("/runs/mismatched-markdown/report/revisions/1/published/markdown")
        assert (invalid.status_code, invalid.json()["error"]["code"]) == (500, "invalid_export")
        for bad_receipt_path in (foreign, forged):
            path = f"/runs/{bad_receipt_path.name}/report/revisions/1/published"
            for fmt in expected:
                response = client.get(f"{path}/{fmt}")
                assert response.status_code == 422, response.text
                assert response.json()["error"]["code"] == "original_reference_unverifiable"
    with (
        serve(root, "--mount", str(mount), **options) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        for fmt in expected:
            response = client.get(f"{BASE}/1/published/{fmt}")
            assert response.status_code == 422, response.text
            assert response.json()["error"]["code"] == "original_reference_unverifiable"
    assert snapshot(tmp_path) == before


def test_portable_reader_classifies_archives_before_serving(tmp_path):
    root = tmp_path / "read"
    root.mkdir()
    cases = (
        ("wrong-id", "UPDATE archive SET run='foreign'", 409, "revision_identity_mismatch"),
        ("wrong-owner", "UPDATE runs SET run='foreign'", 409, "revision_identity_mismatch"),
        ("archive-version", "UPDATE archive SET version=999", 422, "revision_schema_unsupported"),
        ("ruleset", "UPDATE runs SET version='future'", 422, "revision_schema_unsupported"),
        ("head-text", "UPDATE archive SET head='bogus'", 422, "revision_unreadable"),
        ("head-range", "UPDATE archive SET head=10000", 422, "revision_unreadable"),
        ("head-null", "UPDATE archive SET head=NULL", 422, "revision_unreadable"),
        ("head-missing", "DELETE FROM public_reports WHERE revision=1", 422, "revision_unreadable"),
        ("head-stale", "UPDATE archive SET head=0", 422, "revision_unreadable"),
    )
    for run_id, mutation, _, _ in cases:
        folder = root / run_id
        folder.mkdir()
        archive = folder / NAME
        _publish_original_reference(
            archive, run_id, {"status": "not_submitted", "ids": []}, "제출 참조 없음",
        )
        with closing(connect(archive)) as db, db:
            db.execute(mutation)
    corrupt = root / "corrupt"
    corrupt.mkdir()
    (corrupt / NAME).write_bytes(b"corrupt archive")
    unsafe = root / "unsafe"
    unsafe.mkdir()
    (unsafe / NAME).symlink_to(root / "wrong-id" / NAME)
    sidecars = root / "sidecars"
    sidecars.mkdir()
    RunDB(sidecars / NAME).initialize(sidecars.name)
    (sidecars / f"{NAME}-wal").touch()
    before = snapshot(tmp_path)
    with portable_reader(root) as (api, _), httpx.Client(base_url=api, trust_env=False) as client:
        for run_id, _, status, code in (
            *cases,
            ("unknown", None, 404, "run_not_found"),
            ("corrupt", None, 500, "internal_error"),
            ("unsafe", None, 403, "unsafe_revision_path"),
            ("sidecars", None, 503, "traffic_store_busy"),
        ):
            for suffix in ("", "/1/published/json", "/1/published/markdown"):
                response = client.get(f"/runs/{run_id}/report/revisions{suffix}")
                assert response.status_code == status, response.text
                assert response.json()["error"]["code"] == code
    assert snapshot(tmp_path) == before


def test_portable_markdown_checks_revision_without_original_receipt(tmp_path):
    folder = tmp_path / RUN
    folder.mkdir()
    database = folder / NAME
    expected = _publish_original_reference(
        database, RUN, {"status": "not_submitted", "ids": []}, "제출 참조 없음",
    )["markdown"]
    marker = "| 개정 번호 | 1 |\n".encode()
    before = snapshot(tmp_path)
    with (
        portable_reader(tmp_path) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        for number, content in (
            (0, f"# 반복 탐색 보고서\n\n- **실행 ID:** `{RUN}`\n".encode()),
            (1, expected),
        ):
            response = client.get(f"{BASE}/{number}/published/markdown")
            assert response.status_code == 200, response.text
            assert response.content == content
        assert snapshot(tmp_path) == before

        wrong = "| 개정 번호 | 0 |\n".encode()
        for replacement in (wrong, b"", wrong + marker):
            altered = expected.replace(marker, replacement, 1)
            assert altered != expected
            with closing(connect(database)) as db, db:
                db.execute("UPDATE public_reports SET markdown=? WHERE revision=1", (altered,))
            before = snapshot(tmp_path)
            response = client.get(f"{BASE}/1/published/markdown")
            assert response.status_code == 500, response.text
            assert response.json()["error"]["code"] == "invalid_export"
            assert "content-disposition" not in response.headers
            assert snapshot(tmp_path) == before


def test_portable_attachment_uses_the_archived_settlement(tmp_path):
    archive = tmp_path / RUN
    archive.mkdir()
    database = archive / NAME
    expected = _publish_original_reference(
        database, RUN, {"status": "not_submitted", "ids": []}, "제출 참조 없음",
    )
    report = json.loads(expected["json"])
    decision = report.pop("settlement")
    omitted = json.dumps(report).encode()
    with closing(connect(database)) as db, db:
        db.execute("UPDATE public_reports SET json=? WHERE revision=1", (omitted,))
    with (
        portable_reader(tmp_path) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        response = client.get(BASE + "/1/published/json")
        assert response.status_code == 200, response.text
        assert response.content == omitted
    report["settlement"] = decision | {"objective_outcome": "achieved"}
    with closing(connect(database)) as db, db:
        blob = json.dumps(report).encode()
        db.execute("UPDATE public_reports SET json=? WHERE revision=1", (blob,))
    before = snapshot(tmp_path)
    with (
        portable_reader(tmp_path) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        for fmt in expected:
            response = client.get(f"{BASE}/1/published/{fmt}")
            assert response.status_code == 500, response.text
            assert response.json()["error"]["code"] == "invalid_export"
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("alteration", ["foreign-run-row", "initial-body"])
def test_portable_markdown_rejects_wrong_publication_identity(tmp_path, alteration):
    folder = tmp_path / RUN
    folder.mkdir()
    database = folder / NAME
    expected = _publish_original_reference(
        database, RUN, {"status": "not_submitted", "ids": []}, "제출 참조 없음",
    )["markdown"]
    baseline = f"# 반복 탐색 보고서\n\n- **실행 ID:** `{RUN}`\n".encode()
    if alteration == "foreign-run-row":
        marker = f"| 실행 ID | `{RUN}` |\n".encode()
        altered = expected.replace(marker, marker + "| 실행 ID | `other-run` |\n".encode(), 1)
    else:
        altered = baseline
    assert altered != expected
    with closing(connect(database)) as db, db:
        db.execute("UPDATE public_reports SET markdown=? WHERE revision=1", (altered,))
    before = snapshot(tmp_path)
    with (
        portable_reader(tmp_path) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        response = client.get(BASE + "/1/published/markdown")
        assert response.status_code == 500, response.text
        assert response.json()["error"]["code"] == "invalid_export"
        assert "content-disposition" not in response.headers
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize(
    ("reason", "public_reason"),
    [
        ("상세 보고서 정정\n검토 기록 반영", "상세 보고서 정정\n검토 기록 반영"),
        ('{"out_dir":"demo","note":"review"}', '{"note": "review"}'),
    ],
    ids=["multiline", "structured"],
)
def test_portable_reader_preserves_frozen_publications(
    tmp_path, monkeypatch, reason, public_reason,
):
    original_run = ScriptedEngine.run
    guidance = "## 운영자 정정 · 검토 안내"

    def run_with_guidance(self, *args, **kwargs):
        result = original_run(self, *args, **kwargs)
        return replace(result, state=replace(result.state, final_synthesis=guidance))

    monkeypatch.setattr(ScriptedEngine, "run", run_with_guidance)
    root, mount, published = archive_reports(tmp_path)
    run_id = "reporter-case"
    database = tmp_path / "other-publishers" / run_id / NAME
    ledger = SettlementStore(database)
    parent = ledger.read(run_id)
    correction = ledger.correct(run_id, parent["id"], reason=reason, assessment="complete")
    assert not correction["conflict"]
    assert ledger.read(run_id)["reason"] == reason
    with closing(connect(database)) as db:
        number, report, markdown = db.execute(
            "SELECT revision,json,markdown FROM public_reports WHERE revision=2"
        ).fetchone()
    published[run_id][number] = {"json": report, "markdown": markdown}
    public_document = json.loads(report)
    assert public_document["settlement"]["reason"] == public_reason
    assert public_document["operator_correction"]["reason"] == public_reason
    footer = ("- 정정 사유: " + " ".join(public_reason.splitlines()) + "\n").encode()
    assert markdown.endswith(footer)
    RunDB(database).backup(root / run_id / "corrected.sqlite3")
    (root / run_id / "corrected.sqlite3").replace(root / run_id / NAME)
    assert list(published[run_id]) == [0, 1, 2]
    assert all(guidance.encode() in formats["markdown"] for formats in published[run_id].values())
    before = snapshot(tmp_path)
    for serve in (read_service, portable_reader):
        with (
            serve(root, "--mount", str(mount)) as (api, _),
            httpx.Client(base_url=api, trust_env=False) as client,
        ):
            for owner in (RUN, run_id):
                for revision, formats in published[owner].items():
                    for fmt, content in formats.items():
                        url = f"/runs/{owner}/report/revisions/{revision}/published/{fmt}"
                        response = client.get(url)
                        assert response.status_code == 200, (serve.__name__, url, response.text)
                        assert response.content == content
                        assert b"out_dir" not in response.content
                        if owner == run_id and revision == 2:
                            assert b"demo" not in response.content
        assert snapshot(tmp_path) == before
    with closing(connect(mount)) as db, db:
        for selected, replacement in ((0, 1), (1, 0)):
            db.execute(
                "UPDATE public_reports SET markdown=? WHERE revision=?",
                (published[RUN][replacement]["markdown"], selected),
            )
    before = snapshot(tmp_path)
    with (
        portable_reader(root, "--mount", str(mount)) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        for revision in (0, 1):
            response = client.get(f"{BASE}/{revision}/published/markdown")
            assert response.status_code == 500, response.text
            assert response.json()["error"]["code"] == "invalid_export"
            assert "content-disposition" not in response.headers
    assert snapshot(tmp_path) == before
    with (
        portable_reader(root) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        altered_footer = markdown.replace(footer, "- 정정 사유: 다른 정정 기록\n".encode())
        for field in ("settlement", "operator_correction", "markdown"):
            changed = json.loads(report)
            if field != "markdown":
                changed[field]["reason"] = "다른 정정 기록"
            body = altered_footer if field == "markdown" else markdown
            with closing(connect(root / run_id / NAME)) as db, db:
                db.execute(
                    "UPDATE public_reports SET json=?, markdown=? WHERE revision=2",
                    (json.dumps(changed).encode(), body),
                )
            before = snapshot(tmp_path)
            if field == "markdown":
                response = client.get(f"/runs/{run_id}/report/revisions/2/published/json")
                assert response.status_code == 200, response.text
                assert response.json() == public_document
            for fmt in (("markdown",) if field == "markdown" else ("json", "markdown")):
                response = client.get(f"/runs/{run_id}/report/revisions/2/published/{fmt}")
                assert response.status_code == 500, response.text
                assert response.json()["error"]["code"] == "invalid_export"
                assert "content-disposition" not in response.headers
            assert snapshot(tmp_path) == before


def _replace_once(data, old, new):
    assert data.count(old) == 1
    return data.replace(old, new)


def _json_field(data, path, value):
    doc = json.loads(data)
    target = doc
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return json.dumps(doc, ensure_ascii=False).encode()


# Each case states one verdict that differs from the revision's ledger decision.
_VERDICT_MISMATCHES = {
    "json-outcome": (1, "json", lambda b: _json_field(b, ["objective_outcome"], "failed")),
    "json-exit-code": (1, "json", lambda b: _json_field(b, ["exit_code"], 1)),
    "json-completed": (1, "json", lambda b: _json_field(b, ["completed"], False)),
    "json-settlement": (
        1, "json", lambda b: _json_field(b, ["settlement", "objective_outcome"], "failed"),
    ),
    "json-revision-0": (0, "json", lambda b: _json_field(b, ["objective_outcome"], "achieved")),
    "markdown-header": (
        1, "markdown",
        lambda b: _replace_once(b, "- **목표 결과:** `achieved`".encode(),
                                "- **목표 결과:** `failed`".encode()),
    ),
    "markdown-duplicate": (
        1, "markdown",
        lambda b: _replace_once(
            b, "- **목표 결과:** `achieved`\n".encode(),
            "- **목표 결과:** `achieved`\n- **목표 결과:** `failed`\n".encode(),
        ),
    ),
    "markdown-footer": (
        1, "markdown",
        lambda b: _replace_once(b, "` · `achieved`\n".encode(), "` · `failed`\n".encode()),
    ),
    "markdown-revision-0": (
        0, "markdown",
        lambda b: _replace_once(b, "- **목표 결과:** `incomplete`".encode(),
                                "- **목표 결과:** `achieved`".encode()),
    ),
}


def _set_report(mount, revision, fmt, data):
    with closing(connect(mount)) as db, db:
        db.execute(f"UPDATE public_reports SET {fmt}=? WHERE revision=?", (data, revision))


def _assert_served(client, revisions):
    for revision, formats in revisions.items():
        for fmt, expected in formats.items():
            response = client.get(f"{BASE}/{revision}/published/{fmt}")
            assert response.status_code == 200, response.text
            assert response.content == expected


def _assert_rejected(client, revision, fmt):
    response = client.get(f"{BASE}/{revision}/published/{fmt}")
    assert response.status_code == 500, response.text
    assert response.json()["error"]["code"] == "invalid_export"
    assert "content-disposition" not in response.headers


@pytest.mark.parametrize("legacy", [False, True], ids=["versioned", "no-runs-version"])
@pytest.mark.parametrize("portable", [False, True], ids=["directory", "portable"])
def test_published_verdict_matches_settlement_and_legacy_schema(tmp_path, portable, legacy):
    root, mount, published = archive_reports(tmp_path)
    frozen = published[RUN]
    # Fixed writer bytes: the correction states the settlement's achieved verdict.
    assert json.loads(frozen[1]["json"])["settlement"]["objective_outcome"] == "achieved"
    assert json.loads(frozen[1]["json"])["objective_outcome"] == "achieved"
    assert "- **목표 결과:** `achieved`".encode() in frozen[1]["markdown"]
    if legacy:
        with closing(connect(mount)) as db, db:
            db.execute("ALTER TABLE runs DROP COLUMN version")
    serve = portable_reader if portable else read_service
    with (
        serve(root, "--mount", str(mount)) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        before = snapshot(tmp_path)
        listing = client.get(BASE)
        assert listing.status_code == 200, listing.text
        assert listing.json()["revisions"][-1]["revision"] == 1
        _assert_served(client, frozen)
        assert snapshot(tmp_path) == before

        for case, (revision, fmt, mutate) in _VERDICT_MISMATCHES.items():
            _set_report(mount, revision, fmt, mutate(frozen[revision][fmt]))
            before = snapshot(tmp_path)
            _assert_rejected(client, revision, fmt)
            assert snapshot(tmp_path) == before, case
            # The paired original remains readable, so the reader is not rejecting everything.
            _set_report(mount, revision, fmt, frozen[revision][fmt])
            _assert_served(client, {revision: {fmt: frozen[revision][fmt]}})

        # An earlier writer's bytes without the optional verdict fields are still served.
        older = {
            "json": json.dumps(
                {k: v for k, v in json.loads(frozen[0]["json"]).items()
                 if k != "objective_outcome"},
                ensure_ascii=False,
            ).encode(),
            "markdown": _replace_once(
                frozen[0]["markdown"], "- **목표 결과:** `incomplete`\n".encode(), b"",
            ),
        }
        for fmt, data in older.items():
            _set_report(mount, 0, fmt, data)
        before = snapshot(tmp_path)
        _assert_served(client, {0: older, 1: frozen[1]})
        assert snapshot(tmp_path) == before


_SUMMARY_ROW = "- **목표 결과:** `incomplete`\n"
_TABLE_ROW = "| 목표 결과 | `incomplete` |\n"
# (run, revision, stored row, replacement, served). Revision 0's settlement is incomplete;
# rows the renderer shows as verdicts must match it, while code and body text are kept.
_DISPLAYED_ROWS = {
    "list-one-space": (RUN, 0, _SUMMARY_ROW, " - **목표 결과:** `achieved`\n", False),
    "list-three-spaces": (RUN, 0, _SUMMARY_ROW, "   - **목표 결과:** `achieved`\n", False),
    "list-nested": (RUN, 0, _SUMMARY_ROW, "    - **목표 결과:** `achieved`\n", False),
    "list-other-marker": (RUN, 0, _SUMMARY_ROW, "* **목표 결과:** `achieved`\n", False),
    "list-duplicate": (
        RUN, 0, _SUMMARY_ROW, _SUMMARY_ROW + " - **목표 결과:** `incomplete`\n", False,
    ),
    "list-duplicate-mismatch": (
        RUN, 0, _SUMMARY_ROW, _SUMMARY_ROW + "  - **목표 결과:** `achieved`\n", False,
    ),
    "list-after-inline-code": (
        RUN, 0, _SUMMARY_ROW, "``` `표본`\n- **목표 결과:** `achieved`\n", False,
    ),
    "list-after-html-heading": (
        RUN, 0, _SUMMARY_ROW, "<div>\n## 숨김\n</div>\n\n- **목표 결과:** `achieved`\n", False,
    ),
    "table-indented": (
        "reporter-case", 1, _TABLE_ROW, "  | 목표 결과 | `achieved` |\n", False,
    ),
    "table-duplicate": (
        "reporter-case", 1, _TABLE_ROW, _TABLE_ROW + " | 목표 결과 | `achieved` |\n", False,
    ),
    "list-indented-match": (RUN, 0, _SUMMARY_ROW, " - **목표 결과:** `incomplete`\n", True),
    "list-nested-match": (RUN, 0, _SUMMARY_ROW, "    - **목표 결과:** `incomplete`\n", True),
    "table-indented-match": (
        "reporter-case", 1, _TABLE_ROW, "  | 목표 결과 | `incomplete` |\n", True,
    ),
    "header-code-block": (
        RUN, 0, _SUMMARY_ROW,
        _SUMMARY_ROW + "\n```text\n## 코드\n- **목표 결과:** `achieved`\n```\n", True,
    ),
    "header-html-block": (RUN, 0, _SUMMARY_ROW, "<div>\n## 숨김\n</div>\n\n" + _SUMMARY_ROW, True),
    "body-free-text": (
        RUN, 0, "```text\n코드 표본\n```\n",
        "- **목표 결과:** `achieved`\n| 판정 | 서술 |\n\n"
        "```text\n- **목표 결과:** `failed`\n```\n",
        True,
    ),
}


def _variant_db(root, mount, run_id):
    return mount if run_id == RUN else root / run_id / NAME


@pytest.mark.parametrize("portable", [False, True], ids=["directory", "portable"])
def test_displayed_verdict_rows_follow_markdown_rendering(tmp_path, portable):
    root, mount, published = archive_reports(tmp_path)
    serve = portable_reader if portable else read_service
    with (
        serve(root, "--mount", str(mount)) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        for case, (run_id, revision, row, replacement, served) in _DISPLAYED_ROWS.items():
            original = published[run_id][revision]["markdown"]
            changed = _replace_once(original, row.encode(), replacement.encode())
            database = _variant_db(root, mount, run_id)
            url = f"/runs/{run_id}/report/revisions/{revision}/published/markdown"
            with closing(connect(database)) as db, db:
                db.execute(
                    "UPDATE public_reports SET markdown=? WHERE revision=?", (changed, revision),
                )
            before = snapshot(tmp_path)
            response = client.get(url)
            if served:
                assert response.status_code == 200, (case, response.text)
                assert response.content == changed, case
            else:
                assert response.status_code == 500, (case, response.text)
                assert response.json()["error"]["code"] == "invalid_export", case
                assert "content-disposition" not in response.headers, case
            assert snapshot(tmp_path) == before, case
            with closing(connect(database)) as db, db:
                db.execute(
                    "UPDATE public_reports SET markdown=? WHERE revision=?", (original, revision),
                )
            restored = client.get(url)
            assert restored.status_code == 200, (case, restored.text)
            assert restored.content == original, case
        # Current writers omit some verdict fields: rev-1 JSON has no `completed`, export-1
        # JSON no summary outcome, and the fallback summary Markdown no decision row.
        assert "completed" not in json.loads(published["reporter-case"][1]["json"])
        assert "summary" not in json.loads(published[RUN][0]["json"])
        assert "**판정:**".encode() not in published["fallback-case"][0]["markdown"]
        for run_id in (RUN, "reporter-case", "fallback-case"):
            prefix = BASE if run_id == RUN else f"/runs/{run_id}/report/revisions"
            for revision, formats in published[run_id].items():
                for fmt, expected in formats.items():
                    response = client.get(f"{prefix}/{revision}/published/{fmt}")
                    assert response.status_code == 200, (run_id, revision, fmt, response.text)
                    assert response.content == expected


@pytest.mark.parametrize(
    "version",
    ["approval-workflow-v1", "future-ruleset", None],
    ids=["approval", "future", "absent"],
)
def test_portable_reader_rejects_unsupported_decision_without_runs_version(tmp_path, version):
    root, mount, published = archive_reports(tmp_path)
    update = (
        "json_remove(body,'$.version')" if version is None else "json_set(body,'$.version',?)"
    )
    with closing(connect(mount)) as db, db:
        db.execute("ALTER TABLE runs DROP COLUMN version")
        db.execute(f"UPDATE decisions SET body={update}", () if version is None else (version,))
    with (
        portable_reader(root, "--mount", str(mount)) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        before = snapshot(tmp_path)
        for revision in published[RUN]:
            for fmt in ("json", "markdown"):
                _assert_rejected(client, revision, fmt)
        assert snapshot(tmp_path) == before


@pytest.mark.parametrize("oversized", ["json", "markdown"])
def test_portable_reader_applies_attachment_limit(tmp_path, oversized):
    archive = tmp_path / RUN
    archive.mkdir()
    database = archive / NAME
    _publish_original_reference(
        database, RUN,
        {"status": "unavailable", "ids": [], "reason": "already_masked"}, "already_masked",
    )
    with closing(connect(database)) as db, db:
        db.execute(
            f"UPDATE public_reports SET {oversized}=zeroblob(?) WHERE revision=1",
            ((10 << 20) + 1,),
        )
    before = snapshot(tmp_path)
    with (
        portable_reader(tmp_path) as (api, _),
        httpx.Client(base_url=api, trust_env=False) as client,
    ):
        response = client.get(BASE + "/1/published/markdown")
        assert response.status_code == 413
        assert response.json()["error"]["code"] == "export_too_large"
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("directory_reads", [True, False])
def test_read_only_history_with_custom_manager(monkeypatch, directory_reads):
    manager = Mock(spec=RunManagerProtocol)
    manager.get_report_history = Mock(return_value=SimpleNamespace(revisions=[]))
    monkeypatch.setattr(
        "base_harness.server.readonly.REVISION_DIRECTORY_READ_SUPPORTED", directory_reads,
    )
    with (
        LocalReadOnlyRunServer(manager, port=0) as server,
        httpx.Client(base_url=server.url, trust_env=False) as client,
    ):
        response = client.get(BASE)
        if directory_reads:
            assert response.status_code == 200
            assert response.json() == {"run_id": RUN, "revisions": []}
            manager.get_report_history.assert_called_once_with(RUN)
        else:
            assert response.status_code == 501
            assert response.json()["error"]["code"] == "not_implemented"
            manager.get_report_history.assert_not_called()


def test_read_only_reader_copies_inactive_wal_without_source_changes(tmp_path, monkeypatch):
    folder = tmp_path / RUN
    folder.mkdir()
    database = folder / NAME
    expected = _publish_original_reference(
        database, RUN,
        {"status": "unavailable", "ids": [], "reason": "already_masked"}, "already_masked",
    )
    with closing(connect(database)) as pinned, closing(connect(database)) as writer:
        pinned.execute("BEGIN")
        assert pinned.execute("SELECT head FROM archive").fetchone() == (1,)
        statement = "UPDATE public_reports SET markdown=? WHERE revision=1"
        amended = expected["markdown"] + b"\nRead from a pinned WAL fixture.\n"
        with writer:
            writer.execute(statement, (amended,))
        assert Path(f"{database}-wal").stat().st_size > 0
        before = snapshot(tmp_path)
        monkeypatch.setattr(
            "base_harness.server.readonly.REVISION_DIRECTORY_READ_SUPPORTED", False,
        )
        manager = RunManager(None, out_dir=tmp_path)
        with (
            LocalReadOnlyRunServer(
                manager, port=0,
                read_portable_attachment=lambda *args, **kwargs: _read_portable_attachment(
                    None, *args, **kwargs,
                ),
            ) as server,
            httpx.Client(base_url=server.url, trust_env=False) as client,
        ):
            assert client.get(BASE).json()["revisions"][0]["revision"] == 1
            response = client.get(BASE + "/1/published/markdown")
            assert response.status_code == 200, response.text
            assert response.content == amended
        assert snapshot(tmp_path) == before


@pytest.mark.skipif(not UI_BUILT, reason="build artex-web first")
def test_report_tab_through_artex_with_and_without_revision_files(tmp_path):
    root, mount, published = archive_reports(tmp_path)
    before = snapshot(tmp_path)
    with sync_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).is_file():
            pytest.skip("Playwright Chromium is unavailable")
        browser = playwright.chromium.launch()
        try:
            for portable, serve in ((False, read_service), (True, portable_reader)):
                with (
                    serve(root, "--mount", str(mount)) as (api, _),
                    artex_service(api) as web,
                    httpx.Client(base_url=web, trust_env=False) as client,
                ):
                    for run_id, revisions in published.items():
                        path = f"/api/harness-read/runs/{run_id}/report/revisions"
                        listing = client.get(path).json()
                        assert listing.get("latest_only", False) is portable
                        numbers = [row["revision"] for row in listing["revisions"]]
                        assert numbers == ([max(revisions)] if portable else list(revisions))
                        for number, formats in revisions.items():
                            for fmt, content in formats.items():
                                response = client.get(f"{path}/{number}/published/{fmt}")
                                assert response.status_code == 200, response.text
                                assert response.content == content
                    page = browser.new_page()
                    try:
                        page.goto(f"{web}/function/archive/detail/?id={RUN}")
                        panel = page.get_by_role("tabpanel", name="보고서")
                        expect(panel.get_by_text("목표 달성", exact=True)).to_be_visible()
                        summary = panel.get_by_role("table", name="점검 대상별 결과 요약")
                        expect(summary.or_(panel.get_by_text("기록된 점검 결과 없음."))).to_be_visible()
                        panel.get_by_role("tab", name="Markdown 보고서").click()
                        report_heading = panel.get_by_role("heading", name="반복 탐색 보고서")
                        expect(report_heading).to_be_visible()
                        picker = panel.get_by_role("combobox", name="게시 리비전")
                        if portable:
                            expect(picker).to_have_count(0)
                        else:
                            expect(picker).to_have_value("1")
                            picker.select_option("0")
                            expect(panel.get_by_text("목표 미달", exact=True)).to_be_visible()
                    finally:
                        page.close()
        finally:
            browser.close()
    assert snapshot(tmp_path) == before


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_published_archives_and_legacy_through_both_http_boundaries(tmp_path):
    root, mount, published = archive_reports(tmp_path)
    limit = 10 << 20
    at_limit = write_legacy(root, "at-limit")
    at_limit.write_bytes(at_limit.read_bytes().ljust(limit, b" "))
    oversized = write_legacy(root, "large-legacy")
    oversized.write_bytes(oversized.read_bytes().ljust(limit + 1, b" "))
    write_legacy(root, "missing-file").unlink()
    before = snapshot(tmp_path)
    with (
        read_service(root, "--mount", str(mount)) as (api, backend),
        web_service(api) as (web, gateway),
    ):
        for origin, prefix in ((api, ""), (web, "/api")):
            with httpx.Client(base_url=origin, trust_env=False) as client:
                path = prefix + BASE
                history = client.get(path).json()
                assert [row["revision"] for row in history["revisions"]] == [0, 1]
                assert all(row["readable"] is None for row in history["revisions"])
                for revision, formats in published[RUN].items():
                    for fmt, expected in formats.items():
                        response = client.get(f"{path}/{revision}/published/{fmt}")
                        assert response.status_code == 200, response.text
                        assert response.content == expected
                    report = json.loads(formats["json"])
                    expected = ("incomplete", "achieved")[revision]
                    assert report["settlement"]["objective_outcome"] == expected
                assert client.get(path + "/0").status_code == 200
                for suffix in ("/0/items/fixture", "/0/exports/json", "/00", "/10000", "/0/"):
                    assert request(origin, "GET", path + suffix)[0] == 404
                assert request(origin, "POST", path + "/0", body=b"{}")[0] == 405
                assert request(origin, "GET", path + "/0", hosts=["invalid.example"])[0] == 403
                assert request(origin, "GET", path + "/0?other=1")[0] == 400
                assert request(origin, "GET", path + "/%30")[0] == 404
                for resource in ("events/raw", "traffic/record", "exports/json"):
                    assert request(origin, "GET", f"{prefix}/runs/{RUN}/{resource}")[0] == 404
                assert request(origin, "POST", f"{prefix}/runs/{RUN}/report", body=b"{}")[0] == 405
                assert client.get(prefix + "/runs/" + LEGACY).status_code == 404
                legacy = f"{prefix}/runs/{LEGACY}/report/revisions/1"
                assert client.get(legacy).json()["items"][0]["vulnerability_id"] == "legacy-item"
                assert client.get(legacy + "/published/markdown").status_code == 404
                assert client.get(prefix + "/runs/at-limit/report/revisions/1").status_code == 200
                for url, status, code in (
                    (path + "/9/published/json", 404, "revision_not_found"),
                    (legacy + "/published/json", 404, "run_not_found"),
                    (prefix + "/runs/large-legacy/report/revisions/1", 413, "export_too_large"),
                    (
                        prefix + "/runs/missing-file/report/revisions/1",
                        410,
                        "revision_file_missing",
                    ),
                ):
                    response = client.get(url)
                    assert response.status_code == status
                    assert response.json()["error"]["code"] == code
                assert (
                    client.get(prefix + "/runs/pending-case/report/revisions").json()["revisions"]
                    == []
                )
                for run_id in ("reporter-case", "fallback-case"):
                    for revision, formats in published[run_id].items():
                        for fmt, expected in formats.items():
                            response = client.get(
                                f"{prefix}/runs/{run_id}/report/revisions/{revision}/published/{fmt}"
                            )
                            assert response.status_code == 200, response.text
                            assert response.content == expected
    for listener in (backend, gateway):
        assert audit_codes(listener) >= {
            "invalid_host",
            "method_not_allowed",
            "invalid_query_param",
            "not_found",
        }
    assert snapshot(tmp_path) == before
