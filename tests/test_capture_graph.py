import json

import pytest

from base_harness.run_db import RunDB
from base_harness.tools.builtin.run_archive import run_archive_tools
from base_harness.traffic.store import TrafficStore


def test_capture_graph_pages_observations_not_references(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("a")
    assert archive.capture_graph("a") == {"edges": [], "next_after": 0}
    with archive.connect(write=True) as db:
        db.execute(
            "CREATE TABLE traffic_entries(seq INTEGER PRIMARY KEY, run_id, worker_run_id,"
            "transaction_id, source, record_json)"
        )
        for n, run, source, mime in (
            (1, "a", "proxy", "text/html; charset=utf-8"),
            (2, "a", "reference", "text/html"),
            (3, "b", "proxy", "text/javascript"),
            (4, "a", "proxy", "application/javascript"),
        ):
            record = {
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": mime}],
                    "body": {"truncated": False, "text": "never exported"},
                }
            }
            db.execute(
                "INSERT INTO traffic_entries VALUES(?,?,?,?,?,?)",
                (n, run, "worker", str(n), source, json.dumps(record)),
            )
    first = archive.capture_graph("a", limit=1)
    second = archive.capture_graph("a", after=first["next_after"])
    assert [e["to"] for e in first["edges"] + second["edges"]] == [
        {"transaction_id": "1", "kind": "document"},
        {"transaction_id": "4", "kind": "script"},
    ]
    assert "never exported" not in json.dumps(second)
    assert archive.capture_graph("a", after=second["next_after"]) == {"edges": [], "next_after": 4}


def test_append_indexes_html_without_recording_attribute_values(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("a")
    with TrafficStore(archive.path) as traffic:
        traffic.append(
            run_id="a",
            worker_run_id="w",
            source="proxy",
            record={
                "transaction_id": "p",
                "request": {"url": "http://localhost/", "method": "GET"},
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "text/html"}],
                    "body": {
                        "state": "captured",
                        "truncated": False,
                        "text": "<!-- <script> -->\n<script src='example.js'></script>",
                    },
                },
            },
        )
    page = archive.capture_graph("a")
    assert [e["relation"] for e in page["edges"]] == [
        "observed_response",
        "contains_script_element",
    ]
    assert page["edges"][1]["to"] == {"kind": "external", "line": 2, "column": 0}
    assert "example.js" not in json.dumps(page)
    assert all(
        e["provenance"] == {"run_id": "a", "worker_run_id": "w", "transaction_id": "p"}
        for e in page["edges"]
    )


def test_shared_run_keeps_writers_distinct_even_with_identical_transaction_ids(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("shared")
    with TrafficStore(archive.path) as traffic:
        for worker in ("worker-a", "worker-b"):
            traffic.append(
                run_id="shared",
                worker_run_id=worker,
                source="proxy",
                record={"transaction_id": "call-1", "response": {"status": 200}},
            )
    edges = archive.capture_graph("shared")["edges"]
    assert [e["provenance"] for e in edges] == [
        {"run_id": "shared", "worker_run_id": w, "transaction_id": "call-1"}
        for w in ("worker-a", "worker-b")
    ]


def test_referrer_correlates_only_captured_resources(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("a")
    origin = "https://example.test"
    with TrafficStore(archive.path) as traffic:
        for tx, mime, parent in [
            ("home", "text/html", None),
            ("about", "text/html", "/home"),
            ("widget.js", "text/javascript", "/about"),
            ("unrelated.js", "text/javascript", None),
        ]:
            headers = [{"name": "Referer", "value": origin + parent}] if parent else []
            traffic.append(
                run_id="a",
                worker_run_id="w",
                source="proxy",
                record={
                    "transaction_id": tx,
                    "request": {"method": "GET", "url": origin + "/" + tx, "headers": headers},
                    "response": {
                        "status": 200,
                        "headers": [{"name": "content-type", "value": mime}],
                    },
                },
            )
    links = [
        (e["from"]["transaction_id"], e["to"]["transaction_id"])
        for e in archive.capture_graph("a", after=1)["edges"]
        if e["relation"] == "referrer_of"
    ]
    assert links == [("home", "about"), ("about", "widget.js")]


def test_planner_graph_tool_is_run_bound_and_bounded(tmp_path):
    from base_harness.traffic.store import TrafficSchemaError, TrafficStore

    archive = RunDB(tmp_path / "current.sqlite3")
    archive.initialize("current")
    with TrafficStore(archive.path) as traffic:
        for number in (1, 3):
            traffic.append(
                run_id="current", worker_run_id="worker", source="proxy",
                record={"transaction_id": f"tx-{number}", "response": {
                    "status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}],
                    "body": {"state": "captured", "text": "secret-body"},
                }},
            )
        with pytest.raises(TrafficSchemaError, match="another archive"):
            traffic.append(run_id="foreign", worker_run_id="worker", source="proxy",
                           record={"transaction_id": "foreign", "response": {"status": 200}})
    graph = run_archive_tools(archive.path, "current")[2]
    first = json.loads(graph.handler({"limit": 1}, None).content)
    second = json.loads(graph.handler({"after": first["next_after"], "limit": 1}, None).content)
    assert all(page["status"] == "ok" and page["is_error"] is False
               for page in (first, second))
    assert [edge["provenance"]["transaction_id"] for page in (first, second)
            for edge in page["edges"] if edge["relation"] == "observed_response"] == [
                "tx-1", "tx-3"
            ]
    assert "secret-body" not in json.dumps((first, second))
    for arguments in ({"run_id": "foreign"}, {"path": "foreign.sqlite3"},
                      {"after": -1}, {"after": 2**63}, {"limit": 6},
                      {"limit": True}):
        failed = graph.handler(arguments, None)
        assert failed.is_error
        assert json.loads(failed.content) == {"status": "unavailable", "is_error": True}


def test_planner_graph_empty_first_page_is_a_success(tmp_path):
    archive = RunDB(tmp_path / "empty.sqlite3")
    archive.initialize("empty")
    graph = run_archive_tools(archive.path, "empty")[2]

    result = graph.handler({"after": 0, "limit": 5}, None)

    assert not result.is_error
    assert json.loads(result.content) == {
        "status": "ok", "is_error": False, "edges": [], "next_after": 0,
        "script_elements_omitted": 0,
    }


def test_planner_graph_pages_large_run_without_losing_responses(tmp_path):
    archive = RunDB(tmp_path / "large.sqlite3")
    run_id = "r" * 32
    archive.initialize(run_id)
    with TrafficStore(archive.path) as traffic:
        for number in range(4):
            traffic.append(
                run_id=run_id, worker_run_id="w" * 32, source="proxy",
                record={"transaction_id": f"tx-{number}-" + "t" * 32,
                        "response": {
                            "status": 200,
                            "headers": [{"name": "Content-Type", "value": "text/html"}],
                            "body": {"state": "captured", "text": "<script></script>" * 11},
                        }},
            )

    graph = run_archive_tools(archive.path, run_id)[2]
    after = 0
    observed = []
    omitted = 0
    while after < 4:
        result = graph.handler({"after": after}, None)
        assert not result.is_error
        assert len(result.content) <= 12_000
        page = json.loads(result.content)
        assert after < page["next_after"] <= 4
        if after == 0:
            assert page["next_after"] < 4
        observed.extend(edge["provenance"]["transaction_id"] for edge in page["edges"]
                        if edge["relation"] == "observed_response")
        omitted += page["script_elements_omitted"]
        after = page["next_after"]

    assert observed == [f"tx-{number}-" + "t" * 32 for number in range(4)]
    assert omitted == 12


def test_planner_graph_reduces_scripts_for_one_oversized_response(tmp_path):
    archive = RunDB(tmp_path / "one-large.sqlite3")
    archive.initialize("run")
    with TrafficStore(archive.path) as traffic:
        traffic.append(
            run_id="run", worker_run_id="worker", source="proxy",
            record={"transaction_id": "tx", "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "text/html"}],
                "body": {"state": "captured", "text": "<script></script>" * 12},
            }},
        )
    with archive.connect(write=True) as db:
        db.execute(
            "UPDATE capture_script_elements SET nodes=? WHERE seq=1",
            (json.dumps([{"kind": "inline", "line": n, "column": 0,
                          "metadata": "x" * 2_000} for n in range(12)]),),
        )

    graph = run_archive_tools(archive.path, "run")[2]
    result = graph.handler({}, None)
    assert not result.is_error
    assert len(result.content) <= 12_000
    page = json.loads(result.content)
    assert page["next_after"] == 1
    assert [edge["relation"] for edge in page["edges"]].count("observed_response") == 1
    kept = [edge for edge in page["edges"]
            if edge["relation"] == "contains_script_element"]
    assert 0 < len(kept) < 8
    assert page["script_elements_omitted"] == 12 - len(kept)


def test_exhausted_graph_skips_db_until_new_proxy_capture(tmp_path, monkeypatch):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("run")
    reads = []
    original = RunDB.capture_graph

    def counted_read(db, *args, **kwargs):
        reads.append(kwargs.get("after", 0))
        return original(db, *args, **kwargs)

    monkeypatch.setattr(RunDB, "capture_graph", counted_read)
    graph = run_archive_tools(archive.path, "run")[2]
    first = json.loads(graph.handler({"after": 0, "limit": 1}, None).content)
    duplicate_result = graph.handler({"after": 7, "limit": 5}, None)
    duplicate = json.loads(duplicate_result.content)
    assert first["status"] == "ok" and first["edges"] == []
    assert duplicate["status"] == "already_exhausted"
    assert duplicate["reason"] == "no_new_capture_data"
    assert duplicate["is_error"] is False
    assert duplicate_result.synthetic
    assert reads == [0]

    with TrafficStore(archive.path) as traffic:
        traffic.append(
            run_id="run", worker_run_id="worker", source="tool",
            record={"transaction_id": "not-a-capture", "response": {"status": 200}},
        )
        unchanged = json.loads(graph.handler({"after": 0, "limit": 2}, None).content)
        assert unchanged["status"] == "already_exhausted"
        assert reads == [0]
        traffic.append(
            run_id="run", worker_run_id="worker", source="proxy",
            record={"transaction_id": "new", "response": {
                "status": 200, "headers": [], "body": {"state": "captured", "text": "ok"},
            }},
        )
    refreshed = json.loads(graph.handler({"after": 0, "limit": 1}, None).content)
    assert refreshed["status"] == "ok"
    assert [edge["to"]["transaction_id"] for edge in refreshed["edges"]
            if edge["relation"] == "observed_response"] == ["new"]
    assert reads == [0, 0]
