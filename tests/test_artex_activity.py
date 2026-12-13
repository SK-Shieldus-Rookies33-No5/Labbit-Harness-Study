"""Exercise the reader with separated synthetic event, state and masked traffic archives."""

import json
import select
import socket
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from shutil import copy2
from threading import Event, Thread

import httpx
import pytest
from test_read_runs import GATEWAY_READY, audit_codes, read_service, request, snapshot, web_service

from base_harness.engine import RunManager
from base_harness.run_db import MAX_REPORT, NAME, RunDB
from base_harness.server import LocalRunServer
from base_harness.server.readonly import LocalReadOnlyRunServer
from base_harness.settlement import Criteria, SettlementStore
from base_harness.traffic.store import TrafficStore

RUN = "activity-case"
LEGACY = "activity-legacy"
PENDING = "activity-pending"
EMPTY = "activity-empty"
FOREIGN = "activity-other"
PRIVATE = "NeverPublishThisFixtureValue"


@contextmanager
def activity_relay(dispatch):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            dispatch(self)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join(timeout=2)


def begin_stream(handler, *, content_type="text/event-stream; charset=utf-8"):
    handler.send_response(200)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.flush()


def write_frame(handler, kind, seq, body):
    handler.wfile.write(f"id: {seq}\nevent: {kind}\ndata: {json.dumps(body)}\n\n".encode())
    handler.wfile.flush()


def wait_for_stream_disconnect(handler, done):
    readable, _, _ = select.select([handler.connection], [], [], 4)
    if readable and not handler.connection.recv(1, socket.MSG_PEEK):
        done.set()


def graph_state(run_id):
    return {
        "run_id": run_id,
        "nodes": [
            {"node_id": f"objective:{run_id}", "kind": "objective", "label": PRIVATE},
            {"node_id": "intent:intent-planned", "kind": "intent", "label": PRIVATE},
            {"node_id": "intent:intent-nolink", "kind": "intent", "label": PRIVATE},
            {"node_id": "asset:public-url", "kind": "asset", "label": PRIVATE},
        ],
        "edges": [
            {
                "source_id": f"objective:{run_id}",
                "target_id": "intent:intent-planned",
                "relation": "scheduled",
            },
            {
                "source_id": "intent:intent-planned",
                "target_id": "asset:public-url",
                "relation": "targeted",
            },
        ],
        "summaries": [
            {
                "intent_id": "intent-planned",
                "worker_run_id": "worker-summary",
                "round_index": 1,
                "intent": PRIVATE,
                "target": PRIVATE,
                "stop_reason": "completed",
                "steps": 1,
                "tool_calls": 0,
                "final_text": PRIVATE,
            }
        ],
        "final_synthesis": PRIVATE,
    }


def write_activity(database, run_id, records):
    database.append_events(
        [
            {
                "seq": seq,
                "ts": f"2026-11-26T00:00:{seq:02}Z",
                "run_id": run_id,
                "event": kind,
                "round_index": 1,
                "intent_id": intent,
                "worker_run_id": worker,
                "data": {"worker_event": {"event": "worker_start"}, "command": PRIVATE},
            }
            for seq, (kind, intent, worker) in enumerate(records, 1)
        ]
    )


def publish_activity(database, run_id, state):
    ledger = SettlementStore(database.path)
    ledger.start(run_id, Criteria())
    settlement = ledger.settle(run_id, "completed", "planner_completed")
    report = {
        "schema_version": "base-harness-export-1",
        "run_id": run_id,
        "objective": {"objective": f"합성 실행 {run_id}"},
        "status": "completed",
        "stop_reason": "planner_completed",
        "objective_outcome": "incomplete",
        "state": state,
        "settlement": settlement,
        "vulnerabilities": [],
        "evidence_snapshots": [],
    }
    markdown = f"# 실행 {run_id}".encode()
    database.publish(
        run_id,
        0,
        {"run_id": run_id, "revision": 0},
        json.dumps(report).encode(),
        markdown,
        previous=None,
    )


def write_traffic(database, run_id, start, end):
    with TrafficStore(database.path) as writer:
        for index in range(start, end):
            writer.append(
                run_id=run_id,
                intent_id="intent-planned",
                worker_run_id="worker-summary",
                record={
                    "transaction_id": f"tx-{index}",
                    "request": {
                        "method": "GET",
                        "url": f"http://127.0.0.1:1/fixture-{index}?token={PRIVATE}",
                        "headers": [{"name": "Authorization", "value": f"Bearer {PRIVATE}"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "body": {
                            "state": "captured",
                            "text": json.dumps({"sample": "public", "password": PRIVATE}),
                        },
                    },
                },
            )


def archive_activity(directory, *, many=False):
    root, source = directory / "reader", directory / "writer"
    root.mkdir()
    source.mkdir()
    for run_id in (RUN, LEGACY, PENDING, EMPTY, FOREIGN):
        archive = RunDB(source / (run_id + ".db"))
        archive.initialize(run_id)
        state = {"run_id": run_id}
        if run_id == RUN:
            state = graph_state(run_id)
            write_activity(
                archive,
                run_id,
                (
                    ("engine_run_started", "", ""),
                    ("intent_scheduled", "intent-planned", ""),
                    ("worker_event", "intent-public-event", "worker-public-event"),
                    ("future_event", "", ""),
                    ("engine_run_finished", "", ""),
                ),
            )
        elif run_id in (LEGACY, PENDING):
            write_activity(
                archive,
                run_id,
                (
                    ("worker_event", "intent-pair", "worker-pair"),
                    ("intent_scheduled", "intent-unlinked", ""),
                    ("worker_event", "", "worker-unlinked"),
                ),
            )
        elif run_id == FOREIGN:
            state = graph_state(run_id)
            state["nodes"][1]["node_id"] = "intent:foreign-intent"
            state["edges"][0]["target_id"] = "intent:foreign-intent"
            state["summaries"] = []
        if run_id != PENDING:
            publish_activity(archive, run_id, state)
        if run_id in (RUN, EMPTY):
            write_traffic(archive, run_id, 0, (5001 if many else 3) if run_id == RUN else 0)
        target = root / run_id
        target.mkdir()
        archive.backup(target / NAME)
    mount = directory / "mounted-public.db"
    (root / RUN / NAME).rename(mount)
    (root / RUN).rmdir()
    return root, mount, source


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_activity_archives_through_both_gates(tmp_path):
    root, mount, _ = archive_activity(tmp_path)
    before = snapshot(tmp_path)
    with (
        read_service(root, "--mount", str(mount)) as (api, backend),
        web_service(api) as (web, gateway),
    ):
        for base, prefix in ((api, ""), (web, "/api")):
            with httpx.Client(base_url=base, trust_env=False) as client:
                run = f"{prefix}/runs/{RUN}"
                state = client.get(run + "/state")
                assert state.status_code == 200, state.text
                assert PRIVATE not in state.text
                graph = state.json()
                assert graph["run_id"] == RUN
                assert graph["nodes"] == [
                    {"node_id": f"objective:{RUN}", "kind": "objective"},
                    {"node_id": "intent:intent-planned", "kind": "intent"},
                    {"node_id": "intent:intent-nolink", "kind": "intent"},
                ]
                assert graph["edges"] == graph_state(RUN)["edges"][:1]
                assert graph["summaries"] == [
                    {
                        "intent_id": "intent-planned",
                        "worker_run_id": "worker-summary",
                        "round_index": 1,
                        "stop_reason": "completed",
                    }
                ]
                events = client.get(run + "/events?limit=2&after_seq=0")
                assert events.status_code == 200, events.text
                assert PRIVATE not in events.text
                page = events.json()
                assert page["run_id"] == RUN
                assert [row["seq"] for row in page["events"]] == [1, 2]
                assert page["has_more"] is True and page["next_cursor"] == 2
                stream = client.get(run + "/events/stream?after_seq=2")
                assert stream.status_code == 200, stream.text
                assert stream.headers["content-type"].startswith("text/event-stream")
                frames = [
                    dict(line.split(": ", 1) for line in frame.splitlines())
                    for frame in stream.text.strip().split("\n\n")
                ]
                assert [(frame["event"], frame["id"]) for frame in frames] == [
                    ("worker_event", "3"),
                    ("future_event", "4"),
                    ("engine_run_finished", "5"),
                    ("stream_end", "5"),
                ]
                assert json.loads(frames[0]["data"])["worker_run_id"] == "worker-public-event"
                assert json.loads(frames[-1]["data"])["last_seq"] == 5
                assert set(json.loads(frames[-1]["data"])) == {
                    "run_id",
                    "status",
                    "reason",
                    "last_seq",
                }
                assert set(page["events"][0]) == {
                    "seq",
                    "ts",
                    "run_id",
                    "event",
                    "round_index",
                    "intent_id",
                    "worker_run_id",
                }
                assert PRIVATE not in stream.text
                pending = f"{prefix}/runs/{PENDING}"
                for resource in ("", "/state", "/events/stream"):
                    response = client.get(pending + resource)
                    assert response.status_code == 409, response.text
                    assert response.json()["error"]["code"] == "run_not_finished"
                assert len(client.get(pending + "/events").json()["events"]) == 3
                legacy = f"{prefix}/runs/{LEGACY}"
                assert client.get(legacy + "/state").json() == {
                    "run_id": LEGACY,
                    "nodes": [],
                    "edges": [],
                    "summaries": [],
                }
                assert client.get(legacy + "/events").json()["events"][2]["intent_id"] == ""
                for suffix in ("result", "artifacts", "events/raw", "traffic/record", "state/"):
                    assert request(base, "GET", f"{run}/{suffix}")[0] == 404
                for suffix in (
                    "state?limit=1",
                    "events?stream=1",
                    "events?limit=501",
                    "events?limit=2&limit=3",
                    "events?after_seq=01",
                    "events?after_seq=-1",
                    "events/stream?cursor=1",
                    "traffic?offset=9007199254740992",
                    "traffic?text_query=%GG",
                    "traffic?text_query=%FF",
                    "traffic?text_query=%00",
                    "traffic?text_query=+",
                    "traffic?text_query=",
                    "traffic?text_query=%C2%85",
                    "traffic?limit=%31",
                    "traffic?li%6Dit=1",
                    "traffic?target=private",
                ):
                    assert request(base, "GET", f"{run}/{suffix}")[0] == 400
                assert request(base, "POST", run + "/traffic", body=b"{}")[0] == 405
                assert request(base, "GET", run + "/state", hosts=["foreign.invalid"])[0] == 403
                assert (
                    request(
                        base, "GET", run + "/events", headers=[("Accept", "text/event-stream")]
                    )[0]
                    == 400
                )
                for suffix in ("/events", "/events/stream"):
                    assert (
                        request(base, "GET", run + suffix, headers=[("Last-Event-ID", "2")])[0]
                        == 400
                    )
                ahead = client.get(run + "/events/stream?after_seq=6")
                assert ahead.status_code == 400
                assert ahead.json()["error"]["code"] == "invalid_query_param"
                assert (
                    client.get(run + "/traffic", params={"text_query": "😀" * 200}).status_code
                    == 200
                )
                assert (
                    client.get(run + "/traffic", params={"text_query": "😀" * 201}).status_code
                    == 400
                )
                assert (
                    client.get(run + "/traffic", params={"text_query": "\u2003"}).status_code == 400
                )
                assert (
                    client.get(run + "/traffic", params={"text_query": "\ufeff"}).status_code == 200
                )
                assert client.get(run + "/traffic?text_query=%2B").status_code == 200
    for listener in (backend, gateway):
        assert audit_codes(listener) >= {
            "not_found",
            "invalid_query_param",
            "method_not_allowed",
            "invalid_host",
        }
    assert snapshot(tmp_path) == before


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_traffic_masking_snapshot_and_coverage(tmp_path):
    root, mount, source = archive_activity(tmp_path, many=True)
    author = RunDB(source / f"{RUN}.db")
    write_traffic(author, RUN, 5001, 5002)
    replacement = tmp_path / "replacement.db"
    author.backup(replacement)
    with (
        read_service(root, "--mount", str(mount)) as (api, _),
        web_service(api) as (web, _),
        httpx.Client(base_url=web, trust_env=False) as client,
    ):
        target = f"/api/runs/{RUN}/traffic"
        before = snapshot(tmp_path)
        first = client.get(target, params={"limit": 2})
        assert first.status_code == 200, first.text
        assert PRIVATE not in first.text
        page = first.json()
        assert page["matched_total"] == 5001 and page["has_more"] is True
        assert [row["transaction_id"] for row in page["entries"]] == ["tx-0", "tx-1"]
        record = page["entries"][0]["record"]
        assert record["request"]["headers"][0]["value"] == "[masked]"
        assert json.loads(record["response"]["body"]["text"]) == {
            "sample": "public",
            "password": "[masked]",
        }
        pin = page["search"]["as_of_seq"]
        partial = client.get(target, params={"limit": 2, "text_query": "never-found"}).json()
        assert partial["search"]["coverage"] == "scan_limited"
        assert partial["matched_total"] is None and partial["has_more"] is None
        assert partial["entries"] == []
        empty = client.get(f"/api/runs/{EMPTY}/traffic").json()
        assert empty["matched_total"] == 0 and empty["search"]["storage"] == "available"
        missing = client.get(f"/api/runs/{LEGACY}/traffic").json()
        assert missing["matched_total"] is None and missing["search"]["storage"] == "not_configured"
        assert snapshot(tmp_path) == before
        replacement.replace(mount)
        before = snapshot(tmp_path)
        continued = client.get(target, params={"limit": 2, "offset": 4999, "as_of_seq": pin}).json()
        assert continued["matched_total"] == 5001 and continued["search"]["as_of_seq"] == pin
        assert [row["transaction_id"] for row in continued["entries"]] == ["tx-4999", "tx-5000"]
        latest = client.get(target, params={"limit": 2, "offset": 4999}).json()
        assert latest["matched_total"] == 5002 and latest["search"]["as_of_seq"] > pin
        assert snapshot(tmp_path) == before


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_independent_reader_rejects_a_live_wal_on_every_activity_path(tmp_path):
    root, _mount, _ = archive_activity(tmp_path)
    file = root / EMPTY / NAME
    with (
        closing(sqlite3.connect(file)) as writer,
        read_service(root) as (api, _),
        web_service(api) as (web, _),
    ):
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        writer.execute("UPDATE archive SET started_at='2026-11-26T00:00:00Z'")
        writer.commit()
        assert file.with_name(NAME + "-wal").stat().st_size > 0
        assert file.with_name(NAME + "-shm").exists()
        (root / PENDING / (NAME + "-wal")).symlink_to(tmp_path / "absent-sidecar")
        before = snapshot(tmp_path)
        for base, prefix in ((api, ""), (web, "/api")):
            with httpx.Client(base_url=base, trust_env=False) as client:
                for run_id in (EMPTY, PENDING):
                    for resource in ("events", "events/stream", "state", "traffic"):
                        resp = client.get(f"{prefix}/runs/{run_id}/{resource}")
                        assert resp.status_code == 503, resp.text
                        assert resp.json()["error"]["code"] == "traffic_store_busy"
        assert snapshot(tmp_path) == before


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_sse_gateway_forwards_before_upstream_eof_and_aborts_upstream_on_disconnect():
    ended, release = Event(), Event()
    upstream_headers = []

    def dispatch(handler):
        if handler.path.endswith("after_seq=8"):
            begin_stream(handler, content_type="text/html")
            return
        upstream_headers.extend(key.lower() for key in handler.headers)
        begin_stream(handler)
        write_frame(handler, "future_event", 3, {"run_id": RUN, "seq": 3})
        if not release.is_set():
            wait_for_stream_disconnect(handler, ended)
        release.set()

    with (
        activity_relay(dispatch) as upstream,
        web_service(upstream) as (web, _),
        httpx.Client(base_url=web, trust_env=False, timeout=2) as client,
    ):
        path = f"/api/runs/{RUN}/events/stream"
        with client.stream(
            "GET",
            path + "?after_seq=2",
            headers={
                "Authorization": "Bearer fixture-only",
                "Cookie": "fixture=value",
            },
        ) as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")
            assert next(response.iter_lines()) == "id: 3"
            assert not release.is_set()
        assert ended.wait(3)
        assert "authorization" not in upstream_headers and "cookie" not in upstream_headers
        bad = client.get(path + "?after_seq=8")
        assert bad.status_code == 502
        assert bad.json()["error"]["code"] == "upstream_content_type"


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_readonly_distinguishes_unpublished_missing_and_damaged(tmp_path):
    root, _, _ = archive_activity(tmp_path)
    for run_id, damage in (
        ("broken-head", "UPDATE archive SET head=9"),
        ("broken-settlement", "DELETE FROM decisions"),
        ("broken-identity", "UPDATE public_reports SET json=json_set(json,'$.run_id','other')"),
        ("broken-size", f"UPDATE public_reports SET json=zeroblob({MAX_REPORT + 1})"),
    ):
        output = root / run_id / NAME
        output.parent.mkdir()
        archive = RunDB(output)
        archive.initialize(run_id)
        write_activity(archive, run_id, (("intent_scheduled", "unattached", ""),))
        publish_activity(archive, run_id, {"run_id": run_id})
        with closing(sqlite3.connect(output)) as db, db:
            db.execute(damage)
    with closing(sqlite3.connect(root / EMPTY / NAME)) as db, db:
        db.execute("UPDATE traffic_meta SET value='invalid' WHERE key='schema_version'")
    before = snapshot(tmp_path)
    with read_service(root) as (api, _), web_service(api) as (web, _):
        for base, prefix in ((api, ""), (web, "/api")):
            with httpx.Client(base_url=base, trust_env=False) as client:
                for run_id, expected in (
                    ("broken-head", 500),
                    ("broken-settlement", 500),
                    ("broken-identity", 500),
                    ("broken-size", 500),
                    (PENDING, 409),
                    ("missing-run", 404),
                ):
                    run = f"{prefix}/runs/{run_id}"
                    for suffix in ("", "/state", "/events/stream"):
                        response = client.get(run + suffix)
                        assert response.status_code == expected, response.text
                    events = client.get(run + "/events")
                    traffic = client.get(run + "/traffic")
                    assert events.status_code == (404 if expected == 404 else 200)
                    assert traffic.status_code == (404 if expected == 404 else 200)
                corrupt_traffic = client.get(f"{prefix}/runs/{EMPTY}/traffic")
                assert corrupt_traffic.status_code == 500
                assert corrupt_traffic.json()["error"]["code"] == "traffic_store_unreadable"
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("case", [
    "short", "duplicate", "reverse", "empty-more", "changed-last", "replace",
    "complete", "resume", "empty", "filtered",
])
def test_sse_terminal_cursor_and_progress(tmp_path, case):
    root = tmp_path / "reader"
    output = root / RUN / NAME
    output.parent.mkdir(parents=True)
    archive = RunDB(tmp_path / "publisher.db")
    archive.initialize(RUN)
    if case != "empty":
        write_activity(archive, RUN, [
            ("intent_scheduled", "first" if seq <= 10 else "second", "")
            for seq in range(1, 13)
        ])
    publish_activity(archive, RUN, {"run_id": RUN})
    archive.backup(output)
    replacement = tmp_path / "replacement.db"
    if case == "replace":
        copy2(output, replacement)
    before = snapshot(root)
    cursors = []

    class PagedArchive(RunManager):
        def get_snapshot(self, run_id):
            snap = super().get_snapshot(run_id)
            if case == "changed-last" and cursors:
                return replace(snap, last_event_seq=13)
            return snap

        def get_events(self, run_id, *, after_seq=0, limit=None, intent_id=None):
            cursors.append(after_seq)
            page = super().get_events(run_id, after_seq=after_seq, limit=10, intent_id=intent_id)
            if case == "short":
                if after_seq == 10:
                    return replace(page, events=(), next_cursor=10, has_more=False)
                return replace(page, has_more=False)
            if case == "empty-more" and len(cursors) == 1:
                return replace(page, events=(), next_cursor=0, has_more=True)
            if after_seq == 10:
                if case == "replace":
                    replacement.replace(output)
                if case in ("duplicate", "reverse"):
                    stale = replace(page.events[0], seq=10 if case == "duplicate" else 9)
                    return replace(page, events=(stale, *page.events))
            return page

    manager = PagedArchive(lambda *_: None, out_dir=root, read_only=True)
    if case == "filtered":
        server = LocalRunServer(manager, owns_manager=True)
        query = "?intent_id=first"
    else:
        server = LocalReadOnlyRunServer(manager, port=0)
        query = "?after_seq=12" if case == "resume" else ""
    with server, httpx.Client(base_url=server.url, trust_env=False, timeout=3) as client:
        response = client.get(f"/runs/{RUN}/events/stream{query}")
    assert response.status_code == 200
    assert "HTTP/1." not in response.text and "stream_timeout" not in response.text
    assert snapshot(root) == before
    frames = [
        json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")
    ]
    expected = {"complete": 12, "resume": 12, "empty": 0, "filtered": 10}
    if case in expected:
        last = expected[case]
        assert response.text.count("event: stream_end") == 1
        assert frames[-1]["last_seq"] == last
        start = 12 if case == "resume" else 0
        assert [row["seq"] for row in frames[:-1]] == list(range(start + 1, last + 1))
    else:
        assert "stream_end" not in response.text
        if case == "empty-more":
            assert cursors == [0]
        elif case != "changed-last":
            assert [row["seq"] for row in frames] == list(range(1, 11))


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
@pytest.mark.parametrize("change", ["unchanged", "wal", "replace"])
def test_real_sse_does_not_mix_archives_or_append_http_errors(tmp_path, change):
    run_id = "stream-archive"
    output = tmp_path / run_id / NAME
    output.parent.mkdir()
    archive = RunDB(tmp_path / "publisher.db")
    archive.initialize(run_id)
    write_activity(archive, run_id, (("intent_scheduled", "intent-1", ""),) * 40)
    publish_activity(archive, run_id, {"run_id": run_id})
    archive.backup(output)
    replacement = tmp_path / "replacement.db"
    archive.backup(replacement)
    at_second_batch, release = Event(), Event()

    class PausedArchive(RunManager):
        def get_events(self, run_id, *, after_seq=0, limit=None, intent_id=None):
            if after_seq == 32:
                at_second_batch.set()
                release.wait(4)
            return super().get_events(run_id, after_seq=after_seq, limit=limit, intent_id=intent_id)

    manager = PausedArchive(lambda *_: None, out_dir=tmp_path, read_only=True)
    with (
        LocalReadOnlyRunServer(manager, port=0) as server,
        web_service(server.url) as (web, _),
        closing(sqlite3.connect(output)) as writer,
        httpx.Client(base_url=web, trust_env=False, timeout=5) as client,
    ):
        try:
            with client.stream("GET", f"/api/runs/{run_id}/events/stream") as response:
                assert response.status_code == 200
                lines = response.iter_lines()
                assert next(lines) == "id: 1"
                assert at_second_batch.wait(3)
                if change == "wal":
                    assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
                    writer.execute("UPDATE archive SET started_at='2026-11-26T00:00:00Z'")
                    writer.commit()
                if change == "replace":
                    replacement.replace(output)
                frozen = snapshot(tmp_path)
                release.set()
                tail = "\n".join(lines)
                assert "id: 32\n" in tail
                assert "HTTP/1." not in tail
                assert ("id: 33\n" in tail) == (change == "unchanged")
                assert ("event: stream_end" in tail) == (change == "unchanged")
                assert snapshot(tmp_path) == frozen
        finally:
            release.set()
