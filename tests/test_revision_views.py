"""Read-only, offline acceptance for the registered report and item HTTP resources."""

import json
import os
import sqlite3
from contextlib import contextmanager
from unittest.mock import Mock

import httpx
import pytest
from test_reporter_workflow import stack as workflow_stack  # noqa: F401

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.traffic import TrafficStore

BASE = "/runs/run_one/report/revisions"


@contextmanager
def restarted(root):
    manager = Harness(HarnessConfig(log_dir=root)).create_manager(out_dir=root)
    try:
        with (
            LocalRunServer(manager, ServerConfig(host="127.0.0.1", port=0)) as server,
            httpx.Client(base_url=server.url, trust_env=False) as client,
        ):
            yield manager, client
    finally:
        manager.shutdown()


def tree(root):
    return {
        p.relative_to(root): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in root.rglob("*")
        if p.is_file()
    }


def test_archive_survives_revision_and_restart_without_traffic(workflow_stack, monkeypatch):  # noqa: F811
    _, client, root = workflow_stack

    def add(vid):
        response = client.post(
            "/runs/run_one/report",
            json={
                "auto_discover": False,
                "bindings": {
                    vid: [
                        {
                            "transaction_id": "tx-" + vid[-1],
                            "field": "/response/body/text",
                            "quote": "hello-" + vid[-1],
                        }
                    ]
                },
            },
        )
        assert response.status_code == 200, response.text

    add("v-a")
    archive = root / "revisions/run-report-rev-0001.json"
    original = archive.read_bytes()
    first = client.get(BASE + "/1").json()
    assert first["run_loaded"] is True
    add("v-b")
    assert archive.read_bytes() == original
    assert client.get(BASE + "/1").json() == first
    # Both writers have closed. Remove only the synthetic run's traffic data.
    assert (root / "traffic.sqlite3").is_file()
    for path in root.glob("traffic.sqlite3*"):
        path.unlink()
    before = tree(root.parent)
    with restarted(root.parent) as (manager, fresh):
        assert fresh.get("/runs/run_one").status_code == 404
        guards = []
        for owner, name in [
            (TrafficStore, "__init__"),
            (TrafficStore, "_private_wal_snapshot"),
            (TrafficStore, "_copy_snapshot_file"),
            (sqlite3, "connect"),
            (manager, "get_result"),
            (manager, "get_snapshot"),
        ]:
            spy = Mock(side_effect=AssertionError(name))
            monkeypatch.setattr(owner, name, spy)
            guards.append(spy)
        assert fresh.get(BASE + "/1").json() == {**first, "run_loaded": False}
        revs = fresh.get(BASE).json()
        assert [m["revision"] for m in revs["revisions"] if m["registered"]] == [0, 1, 2]
        a = fresh.get(BASE + "/1/items/v-a").json()
        assert a["snapshots"][0]["quote_span"] == {"start": 0, "end": 7, "unit": "codepoint"}
        assert a["evidence_state"] == "quote_verified"
        assert fresh.get(BASE + "/2/items/v-a").json()["snapshots"] == a["snapshots"]
        b1 = fresh.get(BASE + "/1/items/v-b").json()
        assert (b1["snapshots"], b1["evidence_state"]) == ([], "not_searched")
        b2 = fresh.get(BASE + "/2/items/v-b").json()
        assert b2["evidence_state"] == "quote_verified"
        assert b2["snapshots"][0]["transaction_id"] == "tx-b"
        assert fresh.get(BASE + "/0/items/v-a").json()["evidence_state"] == "legacy_unknown"
        assert fresh.get(BASE + "/999").status_code == 404
        assert all(spy.call_count == 0 for spy in guards)
    assert tree(root.parent) == before


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")


@pytest.fixture
def disk(tmp_path):
    folder = tmp_path / "run_one/revisions"
    folder.mkdir(parents=True)
    path = folder / "run-report-rev-0001.json"
    history = folder / "report.history.json"
    write(
        history,
        {
            "schema_version": 1,
            "run_id": "run_one",
            "revisions": [
                {"run_id": "run_one", "revision": 1, "json_path": "/former/location/" + path.name}
            ],
        },
    )
    link = {"run_id": "run_one", "worker_run_id": "w", "intent_id": "i"}
    text = "x" * 121 + "가🙂가🙂" + "y" * 121
    snapshot = {
        **link,
        "snapshot_id": "s1",
        "transaction_id": "tx1",
        "field": "/fields/a~1b/0",
        "quote": "가🙂",
        "masked_transaction": {"fields": {"a/b": [text]}},
        "quote_span": {"start": 123, "end": 125, "unit": "codepoint", "source": "explicit"},
    }
    report = {
        "run_id": "run_one",
        "revision": 1,
        "schema_version": "base-harness-report-rev-1",
        "status": "saved",
        "final_synthesis": "file /home/demo/private.txt",
        "vulnerabilities": [
            {
                **link,
                "vulnerability_id": v,
                "snapshot_ids": ids,
                "finding": {"verdict": "review", "target": "http://sample.test/path"},
            }
            for v, ids in [("A", ["s1", "s2"]), ("B", [])]
        ],
        "evidence_snapshots": [snapshot, {**snapshot, "snapshot_id": "s2"}],
        "vulnerability_outcomes": [
            {
                "vulnerability_id": "B",
                "search": {
                    "storage": "available",
                    "coverage": "scan_limited",
                    "no_response_count": 0,
                    "candidate_limited": False,
                },
            }
        ],
        "binding_outcomes": [
            {
                **link,
                "vulnerability_id": "A",
                "transaction_id": "tx2",
                "accepted": False,
                "quote": "REJECTED_SAMPLE",
                "quote_hash": "HASH_SAMPLE",
                "detail": "was REJECTED_SAMPLE",
                "field": "/note",
                "reason_code": "QUOTE_MISMATCH",
            }
        ],
        "api_key": "CREDENTIAL_SAMPLE",
    }
    write(path, report)
    return tmp_path, history, path, report


def test_disk_citations_are_item_scoped_and_redacted(disk):
    root, _, path, report = disk
    before = tree(root)
    with restarted(root) as (_, client):
        whole = client.get(BASE + "/1")
        assert whole.status_code == 200, whole.text
        assert all(
            s not in whole.text
            for s in ["REJECTED_SAMPLE", "HASH_SAMPLE", "CREDENTIAL_SAMPLE", "/home/demo"]
        )
        assert whole.json()["conclusion"]["status"] == "saved"
        a = client.get(BASE + "/1/items/A").json()
        assert a["finding"]["target"] == "http://sample.test/path"
        assert a["evidence_state"] == "quote_verified" and len(a["snapshots"]) == 2
        assert a["snapshots"][0]["excerpt"] == "x" * 118 + "가🙂가🙂" + "y" * 120
        assert a["rejected"] == [
            {"transaction_id": "tx2", "field": "/note", "reason_code": "QUOTE_MISMATCH"}
        ]
        b = client.get(BASE + "/1/items/B").json()
        assert (b["evidence_state"], b["unverified_reason"]) == ("unverified", "scan_limited")
        assert tree(root) == before
        s = report["evidence_snapshots"][0]
        for patch, check in [
            ({"quote_span": {"start": 122, "end": 124, "unit": "codepoint"}}, "mismatch"),
            ({"field": "/fields/a~1b/00"}, "mismatch"),
            ({"field": "/fields/a~1b"}, "not_string_field"),
            (
                {
                    "field": "/p",
                    "quote": "[MASKED]",
                    "masked_transaction": {"p": "[MASKED]"},
                    "quote_span": {"start": 0, "end": 8, "unit": "codepoint"},
                },
                "placeholder_only",
            ),
            ({"quote": ""}, "observation_only"),
        ]:
            report["evidence_snapshots"][0] = {**s, **patch}
            write(path, report)
            assert client.get(BASE + "/1/items/A").json()["snapshots"][0]["quote_check"] == check
        del s["quote_span"]
        report["evidence_snapshots"][0] = s
        write(path, report)
        legacy = client.get(BASE + "/1/items/A").json()["snapshots"][0]
        assert (legacy["quote_check"], legacy["quote_span"], legacy["quote_found"]) == (
            "legacy_unknown",
            None,
            True,
        )


def test_registered_errors_and_legacy(disk):
    root, history, path, report = disk
    meta = json.loads(history.read_bytes())
    with restarted(root) as (_, client):

        def error(suffix, status, code):
            before = tree(root)
            response = client.get(BASE + suffix)
            assert (response.status_code, response.json()["error"]["code"]) == (status, code)
            assert tree(root) == before

        for bad in ["-1", "01", "abc", "10000", "+1"]:
            error("/" + bad, 400, "invalid_revision")
        error("/1?format=markdown", 400, "invalid_query_param")
        error("/9999", 404, "revision_not_found")
        error("/1/items/missing", 404, "vulnerability_not_found")
        error("/1/items/A%2FB", 400, "invalid_run_id")
        path.unlink()
        error("/1", 410, "revision_file_missing")
        path.write_bytes(b"broken")
        error("/1", 422, "revision_unreadable")
        row = client.get(BASE).json()["revisions"][0]
        assert (row["readable"], row["unreadable_reason"]) == (None, None)
        for patch, status, code in [
            ({"schema_version": "unknown"}, 422, "revision_schema_unsupported"),
            ({"revision": 2}, 409, "revision_identity_mismatch"),
            ({"run_id": "run_two"}, 409, "revision_identity_mismatch"),
            ({"evidence_snapshots": [{"run_id": "run_two"}]}, 500, "cross_run_evidence"),
            (
                {
                    "worker_artifacts": {
                        "w": {"worker_run_id": "w", "result": {"run_id": "unrelated-worker"}}
                    }
                },
                500,
                "cross_run_evidence",
            ),
            ({"vulnerabilities": {}}, 422, "revision_unreadable"),
            ({"evidence_snapshots": []}, 422, "revision_unreadable"),
        ]:
            write(path, {**report, **patch})
            error("/1", status, code)
        write(path, report)
        for registered in ["../revisions/" + path.name, "events.jsonl", "other/" + path.name]:
            meta["revisions"][0]["json_path"] = registered
            write(history, meta)
            error("/1", 403, "unsafe_revision_path")
        meta["revisions"][0].update(revision=0, json_path="run-report-rev-0000.json")
        write(history, meta)
        legacy = {
            k: v
            for k, v in report.items()
            if k not in {"revision", "vulnerability_outcomes", "binding_outcomes"}
        }
        write(
            path.with_name("run-report-rev-0000.json"),
            {**legacy, "schema_version": "base-harness-export-1"},
        )
        data = client.get(BASE + "/0").json()
        assert all(item["evidence_state"] == "legacy_unknown" for item in data["items"])
        assert data["conclusion"]["objective_outcome"] == "legacy_unknown"
        assert data["report"]["binding_outcomes"] == "legacy_unknown"
        assert client.get(BASE + "/0/items/B").json()["search"] == "legacy_unknown"


@pytest.mark.parametrize("component", ["run", "directory", "history", "archive"])
def test_link_at_any_level_denied(disk, component):
    root, history, path, _ = disk
    local = {
        "run": root / "run_one",
        "directory": path.parent,
        "history": history,
        "archive": path,
    }[component]
    moved = root / "other"
    local.rename(moved)
    local.symlink_to(moved)
    before = tree(moved) if moved.is_dir() else moved.read_bytes()
    with restarted(root) as (_, client):
        r = client.get(BASE + "/1")
        assert (r.status_code, r.json()["error"]["code"]) == (403, "unsafe_revision_path")
    assert (tree(moved) if moved.is_dir() else moved.read_bytes()) == before


def test_missing_partial_and_rejected_evidence_remain_distinct(disk):
    root, _, path, report = disk
    outcome = report["vulnerability_outcomes"][0]
    outcome["discovered_count"] = 0
    complete = {
        "storage": "available",
        "coverage": "complete",
        "no_response_count": 0,
        "candidate_limited": False,
    }
    with restarted(root) as (_, client):
        for patch, state, reason in [
            ({}, "no_match_complete", None),
            ({"storage": "busy"}, "unverified", "store_busy"),
            ({"storage": "unreadable"}, "unverified", "store_unreadable"),
            ({"storage": "not_configured"}, "unverified", "storage_not_configured"),
            ({"no_response_count": 1}, "unverified", "no_response_only"),
            ({"candidate_limited": True}, "unverified", "candidate_limited"),
            ({"coverage": "not_searched"}, "not_searched", None),
        ]:
            outcome["search"] = {**complete, **patch}
            write(path, report)
            body = client.get(BASE + "/1/items/B").json()
            assert (body["evidence_state"], body.get("unverified_reason")) == (state, reason)
            assert body["finding"]["verdict"] == "review"
        outcome.pop("search")
        write(path, report)
        assert client.get(BASE + "/1/items/B").json()["evidence_state"] == "legacy_unknown"
        report["binding_outcomes"][0]["vulnerability_id"] = "B"
        write(path, report)
        assert client.get(BASE + "/1/items/B").json()["evidence_state"] == "rejected_only"
        for snap in report["evidence_snapshots"]:
            snap["quote"] = ""
        write(path, report)
        assert client.get(BASE + "/1/items/A").json()["evidence_state"] == "observation_only"


def test_trusted_parent_alias_pinned_and_descendant_links_refused(disk):
    root, _, _, _ = disk
    alias = root.parent / (root.name + "-alias")
    alias.symlink_to(root.parent, target_is_directory=True)
    other = root / "other-root"
    other.mkdir()
    with restarted(alias / root.name) as (_, client):
        assert client.get(BASE + "/1").status_code == 200
        alias.unlink()
        alias.symlink_to(other, target_is_directory=True)
        assert client.get(BASE + "/1").json()["run_id"] == "run_one"
        revisions = root / "run_one/revisions"
        revisions.rename(root / "outside")
        revisions.symlink_to(root / "outside")
        assert client.get(BASE + "/1").json()["error"]["code"] == "unsafe_revision_path"


def test_list_reads_only_registration_and_never_probes_archives(disk, monkeypatch):
    from base_harness.report import revision_view

    root, history, archive, report = disk
    manifest = json.loads(history.read_bytes())
    manifest["revisions"].insert(
        0,
        {
            **manifest["revisions"][0],
            "revision": 2,
            "json_path": "outside.jsonl",
            "note": "token=PRIVATE_SAMPLE",
        },
    )
    write(history, manifest)
    with restarted(root) as (_, client):

        def registrations():
            opened_files = []

            def guard(fn):
                def checked(path, *args, **kwargs):
                    if isinstance(path, (str, os.PathLike)):
                        name = os.path.basename(os.fspath(path))
                        assert not name.startswith("run-report-") and name != "outside.jsonl"
                        if name.endswith(".json"):
                            opened_files.append(name)
                    return fn(path, *args, **kwargs)

                return checked

            with monkeypatch.context() as patch:
                for operation in ("open", "stat", "lstat"):
                    patch.setattr(os, operation, guard(getattr(os, operation)))
                decode = Mock(wraps=revision_view._decode_json)
                patch.setattr(revision_view, "_decode_json", decode)
                patch.setattr(revision_view, "_archive_bytes", Mock(side_effect=AssertionError))
                response = client.get(BASE)
                assert response.status_code == 200 and "PRIVATE_SAMPLE" not in response.text
                assert opened_files == ["report.history.json"] and decode.call_count == 1
            return response.json()["revisions"]

        expected = registrations()
        assert [
            (r["revision"], r["registered"], r["readable"], r["unreadable_reason"])
            for r in expected
        ] == [(1, True, None, None), (2, True, None, None)]
        assert "json_path" not in expected[1]
        for content, status, code in [
            (b"!", 422, "revision_unreadable"),
            (
                json.dumps({**report, "run_id": "run_two"}).encode(),
                409,
                "revision_identity_mismatch",
            ),
            (None, 410, "revision_file_missing"),
        ]:
            if content is None:
                archive.unlink()
            else:
                archive.write_bytes(content)
            assert registrations() == expected
            for suffix in ["/1", "/1/items/A"]:
                resp = client.get(BASE + suffix)
                assert (resp.status_code, resp.json()["error"]["code"]) == (status, code)
        archive.symlink_to(history)
        assert registrations() == expected
        assert client.get(BASE + "/1").json()["error"]["code"] == "unsafe_revision_path"
        assert client.get(BASE + "/2").json()["error"]["code"] == "unsafe_revision_path"
        manifest["revisions"][0]["run_id"] = "run_two"
        write(history, manifest)
        assert client.get(BASE).json()["error"]["code"] == "revision_identity_mismatch"


def test_position_selected_rejected_or_left_ambiguous(workflow_stack):  # noqa: F811
    _, client, root = workflow_stack
    with TrafficStore(root / "traffic.sqlite3") as store:
        store.append(
            run_id="run_one",
            intent_id="intent-x",
            worker_run_id="worker-a",
            record={
                "transaction_id": "tx-position",
                "request": {"method": "GET", "url": "http://127.0.0.1:18080/a"},
                "response": {"status": 200, "body": {"text": "한🙂한🙂"}},
            },
        )

    def bind(**options):
        return client.post(
            "/runs/run_one/report",
            json={
                "auto_discover": False,
                "bindings": {
                    "v-a": [
                        {
                            "transaction_id": "tx-position",
                            "field": "/response/body/text",
                            "quote": "한🙂",
                            **options,
                        }
                    ]
                },
            },
        )

    assert bind(quote_start=True).status_code == 400
    assert bind(quote_start=-1).status_code == 400
    assert bind(quote="", quote_start=0).status_code == 400
    assert bind().status_code == 200
    unknown = client.get(BASE + "/1/items/v-a").json()["snapshots"][0]
    assert (unknown["quote_check"], unknown["quote_span"], unknown["excerpt"]) == (
        "ambiguous",
        None,
        "",
    )
    mismatch = bind(quote_start=1).json()["report_revision"]["binding_outcomes"]
    assert [(b["accepted"], b["reason_code"]) for b in mismatch] == [
        (False, "QUOTE_POSITION_MISMATCH")
    ]
    assert bind(quote_start=2).status_code == 200
    snaps = client.get(BASE + "/3/items/v-a").json()["snapshots"]
    assert len(snaps) == 2
    assert (snaps[1]["quote_check"], snaps[1]["quote_span"]) == (
        "verified",
        {"start": 2, "end": 4, "unit": "codepoint"},
    )
    assert bind(quote_start=2).json()["report_revision"]["added_snapshot_ids"] == []
    assert len(bind(quote_start=0).json()["report_revision"]["added_snapshot_ids"]) == 1


def test_legacy_inferred_repeated_span_does_not_identify_an_occurrence(disk):
    root, _, archive, report = disk
    first = report["evidence_snapshots"][0]
    first["quote_span"] = {"start": 121, "end": 123, "unit": "codepoint"}
    report["revision_history"] = [{"run_id": "run_one", "quote_spans": {"s1": first["quote_span"]}}]
    write(archive, report)
    original = archive.read_bytes()
    with restarted(root) as (_, client):
        whole = client.get(BASE + "/1").json()["report"]
        assert whole["evidence_snapshots"][0]["quote_span"] is None
        assert whole["revision_history"][0]["quote_spans"]["s1"] is None
        citations = client.get(BASE + "/1/items/A").json()["snapshots"]
        assert citations[0]["quote_check"] == "ambiguous" and citations[0]["excerpt"] == ""
        assert citations[1]["quote_check"] == "verified"
    assert archive.read_bytes() == original
