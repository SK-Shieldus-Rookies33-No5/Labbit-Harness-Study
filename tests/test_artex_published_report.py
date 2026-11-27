"""Synthetic publications and HTTP acceptance for the read-only Artex report tab."""

import json
from contextlib import closing
from sqlite3 import connect

import httpx
import pytest
from test_read_runs import NEXT_BUILT, audit_codes, read_service, request, snapshot, web_service
from test_reporter_workflow import ScriptedEngine

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.run_db import NAME, RunDB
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


@pytest.mark.skipif(not NEXT_BUILT, reason="build the Next app first")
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
