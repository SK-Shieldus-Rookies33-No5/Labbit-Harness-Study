"""Offline stage 3 acceptance, including independent ZIP-only integrity and citation checks."""

import csv
import hashlib
import io
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock
from zipfile import ZipFile

import httpx
import pytest
from test_reporter_workflow import _LegacyManager
from test_reporter_workflow import stack as workflow_stack  # noqa: F401
from test_revision_views import BASE, disk, restarted, tree  # noqa: F401

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.report.exporter import (
    build_evidence_zip_bytes,
    render_report_json,
    render_vulnerabilities_csv,
)
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    RunLifecycleStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

URL = BASE + "/1/exports/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def members(data):
    with ZipFile(io.BytesIO(data)) as zf:
        assert len(zf.namelist()) == len(set(zf.namelist()))
        return {n: zf.read(n) for n in zf.namelist()}


def verify_integrity(files):
    manifest = json.loads(files["manifest.json"])
    rows = manifest["members"]
    return (
        len(rows) == len(files) - 1
        and {r["arcname"] for r in rows} == set(files) - {"manifest.json"}
        and all(
            len(files[r["arcname"]]) == r["size_bytes"] and sha(files[r["arcname"]]) == r["sha256"]
            for r in rows
        )
    )


def verify_citations(files):
    trace = json.loads(files["trace.json"])
    for item in trace["items"]:
        for citation in item["snapshots"]:
            if citation["quote_check"] != "verified":
                continue
            snapshot = json.loads(files[citation["evidence_member"]])
            if (
                snapshot["snapshot_id"] != citation["snapshot_id"]
                or snapshot["run_id"] != trace["run_id"]
                or snapshot["field"] != citation["field"]
            ):
                return False
            value = snapshot["masked_transaction"]
            for token in citation["field"][1:].split("/"):
                token = token.replace("~1", "/").replace("~0", "~")
                value = value[int(token)] if isinstance(value, list) else value[token]
            span = citation["quote_span"]
            if (
                span["unit"] != "codepoint"
                or not 0 <= span["start"] < span["end"] <= len(value)
                or value[span["start"] : span["end"]] != citation["quote"]
            ):
                return False
    return True


def test_offline_trace_members_and_independent_tamper_checks(disk):  # noqa: F811
    root, _, archive, report = disk
    report["vulnerabilities"][0]["finding"].update(title="=1+1", run_id="shadow")
    archive.write_text(json.dumps(report), encoding="utf-8")
    source = tree(root)
    with restarted(root) as (_, client):
        summary = client.get(BASE + "/1").json()
        detail = [client.get(BASE + "/1/items/" + v).json() for v in ("A", "B")]
        direct = client.get(URL + "json")
        response = client.get(URL + "evidence_zip")
        for r, suffix in [(direct, "json"), (response, "evidence.zip")]:
            assert r.status_code == 200, r.text[:60]
            filename = "run_one.rev-0001." + suffix
            assert r.headers["Content-Disposition"] == f'attachment; filename="{filename}"'
            assert (root / "run_one/exports/rev-0001" / filename).read_bytes() == r.content
        assert client.get(URL + "json").content == direct.content
        assert client.get(URL + "evidence_zip").content == response.content
    assert {p: v for p, v in tree(root).items() if "exports" not in p.parts} == source
    files = members(response.content)
    assert list(files) == [
        "vulnerabilities.csv",
        "vulnerabilities.json",
        "vulnerabilities/0001_A.json",
        "vulnerabilities/0002_B.json",
        "evidence/0001_s1.json",
        "evidence/0002_s2.json",
        "trace.json",
        "manifest.json",
    ]
    for canary in [
        b"PRIVATE_SAMPLE",
        b"REJECTED_SAMPLE",
        b"HASH_SAMPLE",
        b"CREDENTIAL_SAMPLE",
        b"/home/demo",
    ]:
        assert canary not in direct.content and all(canary not in v for v in files.values())
    trace = json.loads(files["trace.json"])
    assert trace["schema_version"] == "base-harness-revision-trace-1"
    manifest = json.loads(files["manifest.json"])
    assert (manifest["run_id"], manifest["revision"], manifest["schema_version"]) == (
        "run_one",
        1,
        "base-harness-revision-export-1",
    )
    assert manifest["trace_schema_version"] == trace["schema_version"]
    assert verify_integrity(files)
    assert verify_citations(files)
    csv_rows = list(csv.DictReader(io.StringIO(files["vulnerabilities.csv"].decode())))
    assert [(r["run_id"], r["vulnerability_id"], r["snapshot_ids"]) for r in csv_rows] == [
        ("run_one", "A", "s1; s2"),
        ("run_one", "B", ""),
    ]
    assert csv_rows[0]["title"] == "'=1+1"
    assert trace["run_loaded"] is None
    assert trace["report"] == summary["report"] and trace["conclusion"] == summary["conclusion"]
    for item, api in zip(trace["items"], detail, strict=True):
        for citation in item["snapshots"]:
            snapshot = json.loads(files[citation.pop("evidence_member")])
            assert snapshot["snapshot_id"] == citation["snapshot_id"]
        assert {
            k: item[k] for k in ("finding", "search", "snapshots", "rejected", "evidence_state")
        } == {k: api[k] for k in ("finding", "search", "snapshots", "rejected", "evidence_state")}
    required = {
        "vulnerability_id",
        "evidence_state",
        "verdict",
        "snapshot_ids",
        "finding",
        "search",
        "snapshots",
        "rejected",
    }
    assert set(trace["items"][0]) == required
    assert set(trace["items"][1]) == required | {"unverified_reason"}
    assert trace == direct.json()
    assert trace["items"][0]["snapshots"][0]["quote"] == "가🙂"
    assert trace["items"][1]["unverified_reason"] == "scan_limited"

    damaged = dict(files)
    damaged["vulnerabilities.csv"] = b"X" + damaged["vulnerabilities.csv"][1:]
    assert not verify_integrity(damaged)
    changed = json.loads(files["trace.json"])
    changed["items"][0]["snapshots"][0]["field"] = "/wrong"
    damaged = {**files, "trace.json": json.dumps(changed).encode()}
    trace_row = next(r for r in manifest["members"] if r["arcname"] == "trace.json")
    trace_row.update(size_bytes=len(damaged["trace.json"]), sha256=sha(damaged["trace.json"]))
    damaged["manifest.json"] = json.dumps(manifest).encode()
    assert verify_integrity(damaged) and not verify_citations(damaged)


def test_written_revision_and_restart_no_latest_or_db(workflow_stack, monkeypatch):  # noqa: F811
    manager, client, root = workflow_stack

    def bind(v):
        r = client.post(
            "/runs/run_one/report",
            json={
                "auto_discover": False,
                "bindings": {
                    "v-" + v: [
                        {
                            "transaction_id": "tx-" + v,
                            "field": "/response/body/text",
                            "quote": "hello-" + v,
                        }
                    ]
                },
            },
        )
        assert r.status_code == 200

    bind("a")
    for fmt in ("csv", "evidence_zip"):
        assert client.get("/runs/run_one/exports/" + fmt).status_code == 200
        assert client.get("/runs/run_one/exports/" + fmt + "?revision=1").status_code == 400
    before = tree(root)
    first = {fmt: client.get(URL + fmt).content for fmt in ("json", "evidence_zip")}
    assert all(tree(root)[p] == value for p, value in before.items())
    bind("b")
    assert client.get(BASE + "/2/items/v-b").json()["evidence_state"] == "quote_verified"
    assert client.get(BASE + "/1/items/v-b").json()["snapshots"] == []
    assert (root / "run.sqlite3").is_file()
    before = tree(root)
    with restarted(root.parent) as (fresh, client):
        guards = []
        for obj, name in [
            (fresh, "get_result"),
            (fresh, "get_snapshot"),
            (fresh, "search_traffic"),
            (TrafficStore, "__init__"),
            (TrafficStore, "_private_wal_snapshot"),
            (TrafficStore, "_copy_snapshot_file"),
        ]:
            spy = Mock(side_effect=AssertionError(name))
            monkeypatch.setattr(obj, name, spy)
            guards.append(spy)
        for fmt, data in first.items():
            resp = client.get(URL + fmt)
            assert resp.status_code == 200 and resp.content == data
        assert client.get(BASE + "/0/exports/json").json()["revision"] == 0
        assert all(spy.call_count == 0 for spy in guards)
    assert {
        p: v
        for p, v in tree(root).items()
        if "rev-0000" not in p.parts and "rev-0001" not in p.parts
    } == {
        p: v for p, v in before.items() if "rev-0000" not in p.parts and "rev-0001" not in p.parts
    }
    assert all(tree(root)[p] == v for p, v in before.items() if p.parts[0] != "exports")
    assert not list(root.glob("traffic.sqlite3*"))


@pytest.mark.parametrize("component", ["exports", "subfolder", "output"])
def test_destination_links_fail_closed(disk, component):  # noqa: F811
    root, _, _, _ = disk
    other = root / "run_two"
    other.mkdir()
    dest = root / "run_one/exports"
    if component == "exports":
        dest.symlink_to(other, target_is_directory=True)
    else:
        dest.mkdir()
        sub = dest / "rev-0001"
        if component == "subfolder":
            sub.symlink_to(other, target_is_directory=True)
        else:
            sub.mkdir()
            (sub / "run_one.rev-0001.json").symlink_to(other / "sentinel")
    (other / "sentinel").write_bytes(b"other run")
    with restarted(root) as (_, client):
        r = client.get(URL + "json")
        assert (r.status_code, r.json()["error"]["code"]) == (403, "unsafe_export_path")
    assert list(other.iterdir()) == [other / "sentinel"]
    assert (other / "sentinel").read_bytes() == b"other run"


def test_refusal_limits_and_registration_only(disk):  # noqa: F811
    root, _, archive, report = disk
    manager = Harness(HarnessConfig(log_dir=root)).create_manager(out_dir=root)
    try:
        with (
            LocalRunServer(
                manager, ServerConfig(host="127.0.0.1", port=0, max_export_bytes=99)
            ) as srv,
            httpx.Client(base_url=srv.url, trust_env=False) as c,
        ):
            for suffix, status, code in [
                ("json", 413, "export_too_large"),
                ("evidence_zip", 413, "export_too_large"),
                ("csv", 400, "unsupported_revision_export_format"),
                ("markdown", 400, "unsupported_revision_export_format"),
                ("json?path=x", 400, "invalid_query_param"),
            ]:
                r = c.get(URL + suffix)
                assert (r.status_code, r.json()["error"]["code"]) == (status, code)
        with restarted(root) as (_, c):
            assert c.get(BASE + "/01/exports/json").status_code == 400
            assert c.get(BASE + "/999/exports/json").status_code == 404
            assert c.post(URL + "json").status_code == 405
            archive.write_text(json.dumps({**report, "run_id": "run_two"}))
            assert c.get(URL + "json").status_code == 409
            foreign_snap = {**report["evidence_snapshots"][0], "run_id": "run_two"}
            archive.write_text(json.dumps({**report, "evidence_snapshots": [foreign_snap]}))
            r = c.get(URL + "evidence_zip")
            assert (r.status_code, r.json()["error"]["code"]) == (500, "cross_run_evidence")
            archive.write_bytes(b"{")
            assert c.get(URL + "json").status_code == 422
            archive.unlink()
            assert c.get(URL + "json").status_code == 410
            row = c.get(BASE).json()["revisions"][0]
            assert row["registered"] is True and row["readable"] is None
            assert not (root / "run_one/exports").exists()
    finally:
        manager.shutdown()


def test_atomic_publish_cleanup_and_retries(disk, monkeypatch):  # noqa: F811
    from base_harness.report import revision_export

    root, _, _, _ = disk
    with restarted(root) as (_, client):
        good = client.get(URL + "json").content
        file = root / "run_one/exports/rev-0001/run_one.rev-0001.json"
        with monkeypatch.context() as patch:
            patch.setattr(
                revision_export.os, "replace", Mock(side_effect=OSError("private filename"))
            )
            r = client.get(URL + "json")
            assert (r.status_code, r.json()["error"]["code"]) == (500, "export_failed")
            assert "private filename" not in r.text
        assert file.read_bytes() == good and list(file.parent.iterdir()) == [file]
        with ThreadPoolExecutor(2) as pool:
            assert list(pool.map(lambda _: client.get(URL + "json").content, range(2))) == [
                good,
                good,
            ]
        assert file.read_bytes() == good and list(file.parent.iterdir()) == [file]


def test_default_zip_and_csv_golden_bytes(tmp_path):
    finding = Finding("headers", Verdict.FAIL, "sample", "http://sample.test/a", "offline check")
    vuln = VulnerabilityRecord(
        "v", "golden", "i", "w", finding, VulnerabilityStatus.OPEN, snapshot_ids=("s",)
    )
    snap = EvidenceSnapshot(
        "s",
        "golden",
        "i",
        "w",
        "c",
        "tx",
        "headers",
        "http://sample.test/a",
        field="/response/body/text",
        quote="hello",
        masked_transaction={"response": {"body": {"text": "hello"}}},
    )
    result = EngineRunResult(
        "golden",
        ObjectiveSpec("offline"),
        RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED,
        ExplorationState("golden"),
        vulnerabilities=(vuln,),
        evidence_snapshots=(snap,),
    )
    data, _ = build_evidence_zip_bytes(result)
    assert sha(data) == "6d653c9c62bea8415093fe6c92851861aeaa8364cfee8e0611bf1a463dda15f9"
    assert (
        sha(render_vulnerabilities_csv(result)[0].encode())
        == "0e6c26c9176f0c90fa4c2a2ca35ce89bcb93babec7475af6cb923d01d979edbb"
    )
    files = members(data)
    assert json.loads(files["manifest.json"])["objective_outcome"] == "incomplete"
    assert (
        "trace.json" not in files
        and json.loads(files["manifest.json"])["schema_version"] == "base-harness-export-1"
    )

    folder = tmp_path / "golden/revisions"
    folder.mkdir(parents=True)
    name = "run-report-rev-0000.json"
    (folder / name).write_text(render_report_json(result))
    (folder / "report.history.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "run_id": "golden",
                "revisions": [{"revision": 0, "run_id": "golden", "json_path": name}],
            }
        )
    )
    with restarted(tmp_path) as (_, client):
        archived = members(
            client.get("/runs/golden/report/revisions/0/exports/evidence_zip").content
        )
    assert list(archived) == [*list(files)[:-1], "trace.json", "manifest.json"]
    assert all(archived[key] == value for key, value in files.items() if key != "manifest.json")


def test_running_run_and_custom_manager_never_supply_revision_bytes(workflow_stack, monkeypatch):  # noqa: F811
    manager, client, root = workflow_stack
    entry = manager._runs["run_one"]
    with monkeypatch.context() as patch:
        patch.setattr(entry, "status", RunLifecycleStatus.RUNNING)
        spy = Mock(side_effect=AssertionError)
        patch.setattr(manager, "_revision_export", spy)
        r = client.get(URL + "evidence_zip")
        assert (r.status_code, r.json()["error"]["code"]) == (409, "run_not_finished")
        spy.assert_not_called()
    assert not (root / "exports/rev-0001").exists()

    class Custom(_LegacyManager):
        export_report_revision = Mock(return_value=b"untrusted payload")

    with (
        LocalRunServer(Custom(manager), ServerConfig(port=0), owns_manager=False) as srv,
        httpx.Client(base_url=srv.url, trust_env=False) as c,
    ):
        r = c.get(URL + "json")
        assert (r.status_code, r.json()["error"]["code"]) == (501, "not_implemented")
        assert "untrusted payload" not in r.text
        Custom.export_report_revision.assert_not_called()


def test_json_size_boundary_and_single_read(disk, monkeypatch):  # noqa: F811
    from base_harness.report import revision_view

    root, _, _, _ = disk
    with restarted(root) as (_, c):
        expected = c.get(URL + "json").content
    for limit, status in [(len(expected) - 1, 413), (len(expected), 200)]:
        manager = Harness(HarnessConfig(log_dir=root)).create_manager(out_dir=root)
        try:
            with (
                LocalRunServer(manager, ServerConfig(port=0, max_export_bytes=limit)) as srv,
                httpx.Client(base_url=srv.url, trust_env=False) as c,
                monkeypatch.context() as patch,
            ):
                read = Mock(wraps=revision_view._read_bytes)
                patch.setattr(revision_view, "_read_bytes", read)
                r = c.get(URL + "json")
                assert r.status_code == status
                if status == 200:
                    assert r.content == expected
                else:
                    assert r.json()["error"]["code"] == "export_too_large"
                assert [args.args[1] for args in read.call_args_list] == [
                    "report.history.json",
                    "run-report-rev-0001.json",
                ]
        finally:
            manager.shutdown()
