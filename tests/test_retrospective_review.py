"""Synthetic archive fixtures only; the review process cannot contact a target."""

import hashlib
import inspect
import json
import os
import socket
import sqlite3
import subprocess
import time
from contextlib import closing
from dataclasses import replace
from threading import Event, Thread

import pytest

from base_harness import app, run_db_cli, worker_profiles
from base_harness.app import ReportReviewCoordinator, ReviewInvocation
from base_harness.audit import JsonlEventLog
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.engine.manager import _ManagedRun
from base_harness.errors import ToolRegistrationError
from base_harness.planner import Planner, PlannerError
from base_harness.policy import DefaultPolicyGuard
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.run_db import (
    ReviewArchive,
    ReviewFailure,
    ReviewSelection,
    RunDB,
    RunDBReviewReader,
    active_connection,
    publication,
)
from base_harness.server import api
from base_harness.settlement import Criteria, Rule, SettlementStore
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.traffic.store import TrafficStore
from base_harness.types import (
    EngineEvent,
    EngineRunResult,
    EngineStopReason,
    EventType,
    ExplorationState,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunLifecycleStatus,
    ToolCall,
    ToolContext,
    ToolStatus,
)

SECRET = "SENTINEL_NEVER_DISCLOSE"
RUN = "synthetic-run"
AUDITOR = ReviewInvocation(RUN, "reader-b")


def forbidden(*args, **kwargs):
    raise AssertionError("offline boundary called")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    for owner, names in (
        (socket.socket, ("connect", "connect_ex", "bind")),
        (socket, ("create_connection", "getaddrinfo")),
        (subprocess, ("Popen",)),
        (os, ("system",)),
        (app.HttpForwardProxy, ("start",)),
    ):
        for name in names:
            monkeypatch.setattr(owner, name, forbidden)


@pytest.fixture
def live(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize(RUN)
    with TrafficStore(archive.path) as traffic:
        yield archive, traffic


def capture(traffic, tx, worker="writer-a"):
    entry = traffic.append(
        run_id=RUN,
        worker_run_id=worker,
        source="proxy",
        record={
            "transaction_id": tx,
            "request": {"url": "https://example.invalid/?token=" + SECRET, "method": "GET",
                        "headers": [{"name": "Authorization", "value": SECRET}]},
            "response": {"status": 599, "headers": [{"name": "content-type", "value": "text/html"}],
                         "body": {"state": "captured", "truncated": False,
                                  "text": f"<script src='{SECRET}'></script>"}},
        },
    )
    return entry.seq, entry.worker_run_id, entry.transaction_id


def event(archive, seq, worker, log):
    managed = _ManagedRun(RUN, ObjectiveSpec("synthetic"), archive.path.parent,
                          app.CancellationToken())

    def publish(payload):
        record = EngineEvent(seq, "", RUN, "worker_event",
                             worker_run_id=payload["run_id"], data={"worker_event": payload})
        managed.record_events(record)

    app._ForwardingEventSink(log, worker, publish).emit(EventType.TOOL_RESULT, content=SECRET)


def revision(archive, number):
    archive.publish(RUN, number, {"run_id": RUN, "revision": number, "reason": SECRET},
                    b"{}", SECRET.encode(), previous=number - 1 if number else None)


def issue(archive, selection, *, mode="live", invocation=AUDITOR, authorize=None, **kwargs):
    coordinator = ReportReviewCoordinator(
        authorize or (lambda pin, inv, refs: refs is selection and inv is invocation), **kwargs
    )
    pin = ReviewArchive(archive.path, RUN, mode=mode)
    try:
        return coordinator, coordinator.issue(pin, invocation, selection)
    except BaseException:
        pin.close()
        raise


def call(name, raw):
    return ToolCall(SECRET, name, {"should_never_be_used": SECRET}, raw, SECRET)


def execute(session, operation="capture", invocation=AUDITOR, **args):
    if operation == "capture":
        return session.executor.execute(call("capture_explorer", json.dumps(args)), invocation)
    return session.executor.execute(
        call("run_db_read", json.dumps(dict(query=operation, **args))), invocation
    )


def status(result, expected):
    assert result.content == '{"status":"' + expected + '"}'
    assert not result.truncated and result.call_id == "" and not result.findings


def _review_boundary(messages) -> str:
    assert messages and messages[0].role == "system"
    marker = "<<<UNTRUSTED_TOOL_OUTPUT "
    start = messages[0].content.index(marker) + len(marker)
    end = messages[0].content.index(">>>", start)
    boundary = messages[0].content[start:end]
    assert len(boundary) == 16 and int(boundary, 16) >= 0
    assert f"<<<END_UNTRUSTED_TOOL_OUTPUT {boundary}>>>" in messages[0].content
    return boundary


def _unwrap_review_tool(message: Message, boundary: str) -> str:
    header, opening, rest = message.content.split("\n", 2)
    assert header.startswith(f"[call_id={message.tool_call_id} status=") and header.endswith("]")
    assert opening == f"<<<UNTRUSTED_TOOL_OUTPUT {boundary}>>>"
    closing = f"\n<<<END_UNTRUSTED_TOOL_OUTPUT {boundary}>>>"
    assert rest.endswith(closing)
    return rest[: -len(closing)]


class Scripted(app.ReviewModelAdapter):
    def __init__(self, script):
        self.script = iter(script)
        self.results = []
        self.boundary = None

    def complete(self, messages, tools, *, deadline=None):
        assert [tool["function"]["name"] for tool in tools] == ["capture_explorer", "run_db_read"]
        boundary = _review_boundary(messages)
        if self.boundary is None:
            self.boundary = boundary
        else:
            assert boundary == self.boundary
        self.results = [
            _unwrap_review_tool(message, boundary) for message in messages if message.role == "tool"
        ]
        action = next(self.script)
        message = action(self.results) if callable(action) else action
        return ModelResponse(message, FinishReason.TOOL_CALLS if message.tool_calls
                             else FinishReason.STOP)


def contents(archive):
    with sqlite3.connect(archive.path) as db:
        return {
            table: db.execute("SELECT * FROM " + table + " ORDER BY rowid").fetchall()
            for table in ("archive", "public_events", "public_reports", "traffic_entries",
                          "runs", "decisions")
        }


def test_actual_session_strict_private_sink_and_typed_citation(live, tmp_path, capsys, caplog):
    archive, traffic = live
    approved = capture(traffic, "same-tx")
    capture(traffic, SECRET, "writer-a")
    capture(traffic, "same-tx", "writer-c")
    log_path = tmp_path / "worker.jsonl"
    with JsonlEventLog(log_path, "writer-a") as log:
        event(archive, 1, "writer-a", log)
        event(archive, 2, "writer-c", log)
    revision(archive, 0)
    revision(archive, 1)
    ledger = SettlementStore(archive.path)
    ledger.start(RUN, Criteria((Rule("public-criterion", "csv", columns=("value",)),)))
    ledger.settle(RUN, "completed", "max_rounds")
    before = contents(archive)
    log_bytes = log_path.read_bytes()
    selection = ReviewSelection(frozenset({"capture", "summary", "events", "revisions"}),
                                (approved,), ((1, "writer-a"),), (0,))
    coordinator, key = issue(archive, selection)
    malformed = (
        '{"limit":1,"limit":2}', '{"limit":NaN}', '{"limit":Infinity}', '{"limit":true}',
        '{"limit":[]}', '{"cursor":null}', '{"limit":1e400}', '{"limit":0}',
        json.dumps({SECRET: SECRET}), "{" + SECRET, " " * 2049 + "{}",
    )

    def final(results):
        assert results[:len(malformed) + 1] == ['{"status":"invalid_request"}'] * (
            len(malformed) + 1
        )
        observed, summary, events, revisions = map(json.loads, results[-4:])
        (row,) = observed["observations"]
        assert len(row["producer_worker"]) == len(row["transaction"]) == 22
        assert row["status_code"] == 599 and row["relation"] == "observed_response"
        assert observed["next_cursor"] is None
        assert summary == dict(status="ok", lifecycle="completed", stop_reason="max_rounds",
                               objective_outcome="incomplete")
        assert events["events"] == [dict(event=events["events"][0]["event"], kind="worker_event",
                                         producer_worker=row["producer_worker"])]
        assert len(revisions["revisions"]) == 1
        assert set(revisions["revisions"][0]) == {"revision"}
        return Message("assistant", json.dumps({"citations": [row["transaction"]] * 2}))

    model = Scripted([
        Message("assistant", SECRET, tuple(call("capture_explorer", raw) for raw in malformed)
                + (call("run_db_read", json.dumps({"query": SECRET})),)
                + (call("capture_explorer", "{}"),)
                + tuple(call("run_db_read", json.dumps({"query": query}))
                        for query in ("summary", "events", "revisions"))),
        final,
    ])
    session = coordinator.open_session(key, AUDITOR, model=model)
    citations = session.run()
    assert len(citations) == 1
    assert contents(archive) == before and log_path.read_bytes() == log_bytes
    output = capsys.readouterr()
    assert not output.out and not output.err and SECRET not in caplog.text
    assert SECRET not in json.dumps([model.results, session.executor.sink.entries])
    assert session.executor.sink.entries[-4:] == tuple(
        (op, "ok") for op in ("capture", "summary", "events", "revisions")
    )

    def compose(rows):
        (cited,) = rows
        assert cited.origin == (RUN, approved[1], approved[2], approved[0])
        result = EngineRunResult(
            RUN, ObjectiveSpec("synthetic"), RunLifecycleStatus.COMPLETED,
            EngineStopReason.MAX_ROUNDS, ExplorationState(run_id=RUN),
            settlement=archive.outcome(RUN),
        )
        archive.publish(RUN, 2, {"run_id": RUN, "revision": 2},
                        render_report_json(result, citations=rows).encode(),
                        render_report_markdown(result, citations=rows).encode(), previous=1)

    coordinator.publish(
        key, AUDITOR, citations, compose,
        authorize_publication=lambda citation: citation.origin == (RUN, *approved[1:], approved[0])
        and citation.cited_by == AUDITOR.worker,
    )
    status(execute(session), "denied")
    after = contents(archive)
    assert set(k for k in before if before[k] != after[k]) == {"archive", "public_reports"}
    assert after["public_reports"][:-1] == before["public_reports"]
    json_report = archive.report(RUN, "json", revision=2).decode()
    markdown = archive.report(RUN, "markdown", revision=2).decode()
    (persisted,) = json.loads(json_report)["citations"]
    assert persisted == {
        "relation": "cited_observation", "cited_by": AUDITOR.worker,
        "origin": {"run": RUN, "producer_worker": approved[1], "transaction": approved[2]},
    }
    origin = persisted["origin"]
    assert (
        f"`{persisted['cited_by']}` cites `{origin['producer_worker']}`’s recorded response "
        f"(source run `{origin['run']}`, transaction `{origin['transaction']}`)"
    ) in markdown
    # A fresh ordinary archive reader can resolve the citation without a grant or alias key.
    reopened = RunDB(archive.path)
    original = reopened.traffic(origin["run"], origin["producer_worker"], origin["transaction"])
    assert original["response"]["status"] == 599
    for report in (json_report, markdown):
        assert SECRET not in report
        for alias in json.loads(model.results[-4])["observations"][0].values():
            if isinstance(alias, str) and len(alias) == 22:
                assert alias not in report
    for identifier in (RUN, AUDITOR.worker, approved[1], approved[2]):
        assert identifier not in json.dumps(model.results)


def test_runtime_exceptions_and_denial_are_closed(live, monkeypatch, capsys, caplog):
    archive, traffic = live
    approved = capture(traffic, "tx")
    coordinator, key = issue(archive, ReviewSelection(frozenset({"capture"}), (approved,)))
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    connect = sqlite3.connect
    opened = []

    def spy(*args, **kwargs):
        opened.append(args)
        return connect(*args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", spy)
    for wrong in (replace(AUDITOR), ReviewInvocation("different", AUDITOR.worker),
                  ReviewInvocation(RUN, AUDITOR.worker, "other")):
        status(execute(session, invocation=wrong), "denied")
    status(execute(session, "summary"), "denied")
    status(session.executor.execute(call(SECRET, "{}"), AUDITOR), "invalid_request")
    assert opened == []

    def through_driver():
        model = Scripted([
            Message("assistant", tool_calls=(call("capture_explorer", "{}"),)),
            Message("assistant", '{"citations":[]}'),
        ])
        runner = coordinator.open_session(key, AUDITOR, model=model)
        assert runner.run() == ()
        assert model.results == ['{"status":"unavailable"}']
        assert runner.executor.sink.entries == (("capture", "unavailable"),)

    with monkeypatch.context() as patch:
        def malformed_db(*_, **__):
            # Cause a genuine SQLite exception containing a sensitive filename.
            with connect(":memory:") as db:
                db.execute(f'SELECT rowid FROM "/{SECRET}/missing.db"')

        patch.setattr(sqlite3, "connect", malformed_db)
        status(execute(session), "unavailable")
        through_driver()
    with monkeypatch.context() as patch:
        def unexpected(*args):
            raise RuntimeError(SECRET)

        patch.setattr(RunDBReviewReader, "_item", unexpected)
        status(execute(session), "unavailable")
        through_driver()
    assert SECRET not in str((capsys.readouterr(), caplog.text, session.executor.sink.entries))
    coordinator.retire(key)


def test_live_committed_wal_ambient_same_thread_and_frozen_append(live):
    archive, traffic = live
    first = capture(traffic, "first")
    second = capture(traffic, "second")
    selection = ReviewSelection(frozenset({"capture", "events", "summary"}), (second, first))
    coordinator, key = issue(archive, selection)
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    with publication(archive.path):
        writer = active_connection(archive.path)
        writer.execute("UPDATE traffic_entries SET status_code=200 WHERE seq=?", (first[0],))
        names = sorted(os.listdir(archive.path.parent))
        paths = [archive.path.parent / name for name in names if not name.endswith("-shm")]
        files = _child_file_digest(paths)
        page = json.loads(execute(session, limit=1).content)
        assert page["observations"][0]["status_code"] == 599
        assert writer.in_transaction
        assert writer.execute("SELECT status_code FROM traffic_entries WHERE seq=?",
                              (first[0],)).fetchone() == (200,)
        assert sorted(os.listdir(archive.path.parent)) == names
        assert _child_file_digest(paths) == files
    capture(traffic, "append")
    cursor = page["next_cursor"]
    status(execute(session, "events", cursor=cursor), "invalid_request")
    status(execute(session, cursor=cursor[:-1] + ("a" if cursor[-1] != "a" else "b")),
           "invalid_request")
    next_page = json.loads(execute(session, cursor=cursor).content)
    assert len(next_page["observations"]) == 1 and next_page["next_cursor"] is None
    assert next_page["observations"][0]["transaction"] != page["observations"][0]["transaction"]
    assert json.loads(execute(session, "events").content)["events"] == []
    status(execute(session, "summary"), "missing")
    coordinator.end_run(RUN)
    status(execute(session, cursor=cursor), "denied")


def test_expiry_stops_driver_and_stale_cursors_cannot_renew(live):
    archive, traffic = live
    selection = ReviewSelection(frozenset({"capture"}),
                                tuple(capture(traffic, str(i)) for i in range(2)))
    now = [0]
    coordinator, key = issue(archive, selection, clock=lambda: now[0])
    observed = []

    def expire(results):
        observed.append(json.loads(results[0])["next_cursor"])
        now[0] = 301
        return Message("assistant", tool_calls=(
            call("capture_explorer", json.dumps({"cursor": observed[0]})),
        ))

    model = Scripted([Message("assistant", tool_calls=(call("capture_explorer", '{"limit":1}'),)),
                      expire, forbidden])
    session = coordinator.open_session(key, AUDITOR, model=model)
    assert session.run() == ()
    assert session.executor.sink.entries == (("capture", "ok"), ("unknown", "denied"))
    status(execute(session, cursor=observed[0]), "denied")
    new_pin = ReviewArchive(archive.path, RUN, mode="live")
    renewed = coordinator.issue(new_pin, AUDITOR, selection)
    newer = coordinator.open_session(renewed, AUDITOR, model=Scripted([]))
    status(execute(newer, cursor=observed[0]), "invalid_request")
    assert len(json.loads(execute(newer).content)["observations"]) == 2
    with pytest.raises(ReviewFailure, match="denied"):
        ReportReviewCoordinator(lambda *_: True).verify(renewed, AUDITOR)
    coordinator.retire(renewed)


def test_page_budgets_50_exact_fit_and_reduced_pages(live, tmp_path):
    archive, traffic = live
    captures = tuple(capture(traffic, f"id-{i}") for i in range(50))
    with JsonlEventLog(tmp_path / "original.jsonl", "writer-a") as log:
        for seq in range(1, 51):
            event(archive, seq, "writer-a", log)
            revision(archive, seq - 1)
    coordinator, key = issue(archive, ReviewSelection(
        frozenset({"capture", "events", "revisions"}), captures,
        tuple((i, "writer-a") for i in range(1, 51)), tuple(range(50)), True,
    ))
    with pytest.raises(ValueError, match="at least 512"):
        coordinator.open_session(key, AUDITOR, model=Scripted([]), max_output_chars=511)
    for operation, rows in (("capture", "observations"), ("events", "events"),
                            ("revisions", "revisions")):
        full = execute(coordinator.open_session(key, AUDITOR, model=Scripted([])),
                       operation, limit=50)
        expected = json.loads(full.content)[rows]
        assert len(expected) == 50 and not full.truncated and len(full.content.encode()) < 16384
        exact = coordinator.open_session(key, AUDITOR, model=Scripted([]),
                                         max_output_chars=len(full.content) + 1)
        assert execute(exact, operation, limit=50).content == full.content
        for cap in (512, len(full.content)):
            small = coordinator.open_session(key, AUDITOR, model=Scripted([]), max_output_chars=cap)
            cursor = None
            concatenated = []
            while True:
                args = {"cursor": cursor} if cursor else {}
                result = execute(small, operation, limit=50, **args)
                assert not result.truncated and len(result.content.encode()) < cap
                page = json.loads(result.content)
                assert page[rows]
                concatenated.extend(page[rows])
                cursor = page["next_cursor"]
                if cursor is None:
                    break
                assert len(cursor) <= 128
            assert concatenated == expected
    coordinator.retire(key)


def test_cli_scoped_parity_pin_and_no_operator_fallback(live, tmp_path, capsys):
    archive, traffic = live
    selection = ReviewSelection(frozenset({"capture", "events", "revisions", "summary"}),
                                tuple(capture(traffic, str(i)) for i in range(3)),
                                ((1, None),), (0,), True)
    with JsonlEventLog(tmp_path / "original.jsonl", "writer-a") as log:
        event(archive, 1, "writer-a", log)
    revision(archive, 0)
    coordinator, key = issue(archive, selection)
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    backup = tmp_path / "backup.db"
    copy = tmp_path / "copy.db"
    archive.backup(backup)
    archive.backup(copy)
    backup_bytes = backup.read_bytes()
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    manifest = private / "approved.json"
    alias_key = coordinator.verify(key, AUDITOR).binding.alias_key
    run_db_cli.provision_review_manifest(manifest, backup, RUN, selection, alias_key=alias_key)

    def cli(operation, path=backup, *args, use_manifest=True):
        argv = ["review", operation, str(path), *args]
        if use_manifest:
            argv += ["--manifest", str(manifest)]
        code = run_db_cli.main(argv)
        stdout, stderr = capsys.readouterr()
        assert not stderr and SECRET not in stdout
        return code, json.loads(stdout)

    for operation in ("events", "revisions", "summary"):
        expected = json.loads(execute(session, operation).content)
        assert cli(operation) == (0 if expected["status"] == "ok" else 1, expected)
    live_page = json.loads(execute(session, limit=1).content)
    code, backup_page = cli("capture", backup, "--limit", "1")
    assert code == 0 and live_page["observations"] == backup_page["observations"]
    live_cursor, backup_cursor = live_page["next_cursor"], backup_page["next_cursor"]
    assert cli("capture", backup, "--cursor", live_cursor)[1] == {"status": "invalid_request"}
    status(execute(session, cursor=backup_cursor), "invalid_request")
    assert cli("capture", copy, "--cursor", backup_cursor)[1] == {"status": "unavailable"}
    capture(traffic, "later")
    assert backup.read_bytes() == backup_bytes
    assert len(cli("capture", backup, "--cursor", backup_cursor)[1]["observations"]) == 2
    assert cli("capture", use_manifest=False)[1] == {"status": "denied"}
    sidecar = backup.with_name(backup.name + "-shm")
    sidecar.write_bytes(b"unchanged")
    assert cli("capture")[1] == {"status": "unavailable"}
    assert sidecar.read_bytes() == b"unchanged"
    sidecar.unlink()
    symlink = backup.with_name("link")
    symlink.symlink_to(backup)
    assert cli("capture", symlink)[1] == {"status": "unavailable"}
    backup.rename(backup.with_suffix(".moved"))
    copy.rename(backup)
    assert cli("capture")[1] == {"status": "unavailable"}
    manifest.unlink()
    assert cli("capture")[1] == {"status": "denied"}
    coordinator.retire(key)


@pytest.mark.parametrize("revoke", [True, False], ids=["interrupt", "deadline"])
def test_sqlite_vm_cancel_or_timeout_closes_on_owner_thread(live, monkeypatch, revoke):
    archive, traffic = live
    selection = ReviewSelection(frozenset({"capture"}), (capture(traffic, "row"),))
    coordinator, key = issue(archive, selection)
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]), timeout_s=0.4)
    running = Event()
    read_done = Event()
    results = []

    def slow(self, db, operation):
        running.set()
        db.execute("WITH RECURSIVE t(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM t "
                   "WHERE x<1000000000) SELECT max(x) FROM t").fetchone()

    monkeypatch.setattr(RunDBReviewReader, "_validate", slow)

    def read():
        results.append(execute(session))
        read_done.set()

    started = time.monotonic()
    thread = Thread(target=read)
    thread.start()
    assert running.wait(1)
    if revoke:
        coordinator.retire(key)
        assert key not in coordinator._store.active
    assert read_done.wait(1)
    thread.join()
    assert time.monotonic() - started < 1
    status(results[0], "denied" if revoke else "timeout")
    assert results[0].status is (ToolStatus.BLOCKED if revoke else ToolStatus.TIMEOUT)
    assert not coordinator._store.active
    with sqlite3.connect(archive.path, timeout=0) as writer:
        assert writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
    coordinator.retire(key)


def test_general_catalog_planner_and_server_have_no_review_route(monkeypatch):
    monkeypatch.setattr(ReportReviewCoordinator, "issue", forbidden)
    monkeypatch.setattr(ReportReviewCoordinator, "verify", forbidden)
    monkeypatch.setattr(sqlite3, "connect", forbidden)
    registry = ToolRegistry()
    specs = app._review_specs()
    for spec in specs:
        with pytest.raises(ToolRegistrationError, match="reserved"):
            registry.register(spec)
    schema = json.dumps(Planner(Scripted([]), registry)._schema())
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    for spec in specs:
        assert spec.name not in schema
        result = executor.execute(ToolCall("id", spec.name, {}, "{}"), ToolContext(RUN, "id"))
        assert result.status is ToolStatus.UNKNOWN_TOOL
    assert "reporting_audit" not in schema
    assert "reporting_audit" not in worker_profiles.load_profiles()
    assert "ReportReviewCoordinator" not in inspect.getsource(api)
    assert "issue" not in api.RunManagerProtocol.__dict__
    assert "verify" not in api.RunManagerProtocol.__dict__
    handler = object.__new__(api._RunHttpHandler)
    responses = []
    handler._send_error_json = lambda status, *args, **kwargs: responses.append(int(status))
    handler._require_local_browser_origin = lambda _method: None
    for name in ("capture_explorer", "run_db_read", "reporting_audit", "review/issue"):
        handler.path = f"/runs/{RUN}/{name}"
        handler._dispatch("POST")
    assert responses == [404] * 4
    planner = Planner(Scripted([]), registry)
    step = dict(id="synthetic", task="report", instructions="report", tools=[],
                profile_id="reporting_audit", max_steps=1, max_tool_calls=0)
    with pytest.raises(PlannerError):
        planner.parse("report", json.dumps({"tasks": [step]}))
    step["profile_id"] = "general"
    step["tools"] = ["capture_explorer", "run_db_read"]
    with pytest.raises(PlannerError):
        planner.parse("report", json.dumps({"tasks": [step]}))


@pytest.mark.parametrize("stage", ["before_connect", "before_delivery"])
def test_revocation_before_registration_or_delivery(live, monkeypatch, stage):
    archive, traffic = live
    selection = ReviewSelection(frozenset({"capture"}), (capture(traffic, "row"),))
    coordinator, key = issue(archive, selection)
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    point = Event()
    resume = Event()
    result = []
    if stage == "before_connect":
        original = app._ReviewGuard.connection

        def barrier(self, *args):
            point.set()
            assert resume.wait(1)
            return original(self, *args)

        monkeypatch.setattr(app._ReviewGuard, "connection", barrier)
        monkeypatch.setattr(sqlite3, "connect", forbidden)
    else:
        original = app._ReviewGuard.delivery

        def barrier(self, *args):
            point.set()
            assert resume.wait(1)
            return original(self, *args)

        monkeypatch.setattr(app._ReviewGuard, "delivery", barrier)

    thread = Thread(target=lambda: result.append(execute(session)))
    thread.start()
    try:
        assert point.wait(1)
        coordinator.retire(key)
        assert not coordinator._store.active
    finally:
        resume.set()
        thread.join(timeout=1)
    assert not thread.is_alive()
    status(result[0], "denied")


def test_exact_authority_malformed_schema_and_values(live):
    archive, traffic = live
    first = capture(traffic, "duplicate")
    unrelated = capture(traffic, "duplicate", "writer-c")
    with pytest.raises(ReviewFailure, match="unavailable"):
        issue(archive, ReviewSelection(frozenset({"capture"}),
                                      ((unrelated[0], first[1], first[2]),)))
    with pytest.raises(ValueError):
        ReviewSelection(frozenset({"capture"}), ((42, f"https://{SECRET}", "tx"),))
    with pytest.raises(ReviewFailure, match="denied"):
        issue(archive, ReviewSelection(frozenset({"capture"}), (first,)),
              authorize=lambda *_: None)
    coordinator, key = issue(archive, ReviewSelection(frozenset({"capture"}), (first,)))
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    with sqlite3.connect(archive.path) as db:
        db.execute("UPDATE traffic_entries SET status_code=? WHERE seq=?", (SECRET, first[0]))
    status(execute(session), "unavailable")
    with sqlite3.connect(archive.path) as db:
        db.execute("UPDATE archive SET version=99")
    status(execute(session), "unavailable")
    with sqlite3.connect(archive.path) as db:
        db.execute("UPDATE archive SET version=1")
        db.execute("DROP TABLE traffic_entries")
        db.execute("CREATE TABLE traffic_entries(seq INT PRIMARY KEY, run_id, worker_run_id,"
                   "transaction_id, source, status_code)")
    status(execute(session), "unavailable")
    coordinator.retire(key)
    coordinator, key = issue(archive, ReviewSelection(frozenset({"capture"})))
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    assert json.loads(execute(session).content) == {
        "status": "ok", "observations": [], "next_cursor": None
    }
    coordinator.retire(key)


@pytest.mark.parametrize("published", [False, True])
def test_summary_denial_is_independent_of_publication(live, monkeypatch, published):
    archive, _ = live
    if published:
        ledger = SettlementStore(archive.path)
        ledger.start(RUN, Criteria(()))
        ledger.settle(RUN, "completed", "max_rounds")
    coordinator, key = issue(archive, ReviewSelection(frozenset({"events"})))
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    monkeypatch.setattr(sqlite3, "connect", forbidden)
    status(execute(session, "summary"), "denied")
    coordinator.retire(key)


def test_summary_allowlist_and_missing_decision_reference(live):
    archive, _ = live
    ledger = SettlementStore(archive.path)
    ledger.start(RUN, Criteria((Rule(SECRET, "csv", columns=("value",)),)))
    ledger.settle(RUN, "completed", "max_rounds")
    selection = ReviewSelection(frozenset({"summary"}))
    coordinator, key = issue(archive, selection)
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    assert json.loads(execute(session, "summary").content) == {
        "status": "ok", "lifecycle": "completed", "stop_reason": "max_rounds",
        "objective_outcome": "incomplete",
    }
    coordinator.retire(key)
    with closing(sqlite3.connect(archive.path)) as db, db:
        db.execute("UPDATE runs SET current=?", (SECRET,))
    with pytest.raises(ReviewFailure, match="unavailable"):
        issue(archive, selection)


def test_private_review_profile_remains_reserved(tmp_path, monkeypatch):
    monkeypatch.setattr(worker_profiles, "ROOT", tmp_path)
    profiles = tmp_path / "profiles/workers"
    profiles.mkdir(parents=True)
    (profiles / "custom.json").write_text(json.dumps(dict(
        schema_version=1, id="reporting_audit", allowed_tools=None, skill_paths=[],
    )))
    with pytest.raises(ValueError, match="reserved"):
        worker_profiles.load_profiles()


@pytest.mark.parametrize("name", ["run_db_read", "capture_explorer"])
def test_general_profile_can_allow_run_archive_tool(tmp_path, monkeypatch, name):
    monkeypatch.setattr(worker_profiles, "ROOT", tmp_path)
    profiles = tmp_path / "profiles/workers"
    profiles.mkdir(parents=True)
    (profiles / "custom.json").write_text(json.dumps(dict(
        schema_version=1, id="custom", allowed_tools=[name], skill_paths=[],
    )))
    assert worker_profiles.select_profile("custom").tools_for((name,)) == (name,)


def test_event_projection_rejects_mismatched_actor_and_unknown_kind(live, tmp_path):
    archive, _ = live
    with JsonlEventLog(tmp_path / "actual.jsonl", "writer-a") as log:
        event(archive, 1, "writer-a", log)
    with pytest.raises(ReviewFailure, match="unavailable"):
        issue(archive, ReviewSelection(frozenset({"events"}), events=((1, "writer-b"),)))
    selection = ReviewSelection(frozenset({"events"}), events=((1, "writer-a"),))
    coordinator, key = issue(archive, selection)
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    with sqlite3.connect(archive.path) as db:
        db.execute("UPDATE public_events SET event=?", (SECRET,))
    status(execute(session, "events"), "unavailable")
    coordinator.retire(key)


def test_forged_citation_cannot_reach_composer(live):
    archive, traffic = live
    first = capture(traffic, "approved")
    capture(traffic, "hidden")
    coordinator, key = issue(archive, ReviewSelection(frozenset({"capture"}), (first,)))
    binding = coordinator.verify(key, AUDITOR).binding
    forged = app._ReviewCitationHandle(key, binding.alias("transaction", "writer-a", "hidden"))
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    with pytest.raises(ReviewFailure, match="denied"):
        coordinator.publish(key, AUDITOR, (forged,), forbidden, authorize_publication=forbidden)
    status(execute(session), "denied")


def test_private_citation_requires_separate_publication_permission(live):
    archive, traffic = live
    ref = capture(traffic, SECRET)
    coordinator, key = issue(archive, ReviewSelection(frozenset({"capture"}), (ref,)))
    model = Scripted([
        Message("assistant", tool_calls=(call("capture_explorer", "{}"),)),
        lambda results: Message("assistant", json.dumps({
            "citations": [json.loads(results[0])["observations"][0]["transaction"]],
        })),
    ])
    session = coordinator.open_session(key, AUDITOR, model=model)
    citations = session.run()
    assert len(citations) == 1 and SECRET not in json.dumps(model.results)
    approved = set()
    with pytest.raises(ReviewFailure, match="denied"):
        coordinator.publish(
            key, AUDITOR, citations, forbidden,
            authorize_publication=lambda citation: citation.origin in approved,
        )
    status(execute(session), "denied")


def test_live_lifecycle_preserves_sqlite_process_locks(live):
    fcntl = pytest.importorskip("fcntl")
    archive, traffic = live
    selection = ReviewSelection(frozenset({"capture"}), (capture(traffic, "row"),))

    def shared_lock_blocks_independent_process():
        # SQLite's unix VFS SHARED lock range on the main database file.
        # An exclusive nonblocking lock attempt detects the parent's lock;
        # a same-process F_GETLK/lockf probe would ignore that lock.
        child = os.fork()
        if child == 0:
            try:
                fd = os.open(archive.path, os.O_RDWR)
                try:
                    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 510, 0x40000002)
                except BlockingIOError:
                    os._exit(10)
                os._exit(11)
            except BaseException:
                os._exit(12)
        _, outcome = os.waitpid(child, 0)
        assert os.waitstatus_to_exitcode(outcome) == 10

    with closing(sqlite3.connect(archive.path)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT run FROM archive").fetchone()
        shared_lock_blocks_independent_process()
        coordinator, key = issue(archive, selection)
        shared_lock_blocks_independent_process()
        session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
        assert execute(session).ok
        shared_lock_blocks_independent_process()
        coordinator.retire(key)
        shared_lock_blocks_independent_process()
        key = coordinator.issue(ReviewArchive(archive.path, RUN, mode="live"), AUDITOR, selection)
        coordinator.end_run(RUN)
        shared_lock_blocks_independent_process()


def _child_file_digest(paths):
    """Never open/close the main file from the live SQLite writer's process."""
    rfd, wfd = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            os.close(rfd)
            data = json.dumps([hashlib.sha256(path.read_bytes()).hexdigest() for path in paths])
            os.write(wfd, data.encode("ascii"))
        except BaseException:
            os._exit(1)
        os._exit(0)
    os.close(wfd)
    with os.fdopen(rfd, "rb") as response:
        data = response.read()
    _, outcome = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(outcome) == 0
    return json.loads(data)


def test_live_archive_rejects_non_wal_even_with_sidecar_names(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize(RUN)
    with closing(sqlite3.connect(archive.path)) as setup:
        assert setup.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    for suffix in ("-wal", "-shm"):
        archive.path.with_name(archive.path.name + suffix).touch()
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    with pytest.raises(ReviewFailure, match="unavailable"):
        issue(archive, ReviewSelection(frozenset({"events"})))
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


def test_live_pin_rejects_same_run_replacement(live, tmp_path):
    archive, traffic = live
    selection = ReviewSelection(frozenset({"capture"}),
                                tuple(capture(traffic, str(n)) for n in range(2)))
    coordinator, key = issue(archive, selection)
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    cursor = json.loads(execute(session, limit=1).content)["next_cursor"]
    replacement = tmp_path / "replacement.db"
    original = tmp_path / "original.db"
    archive.backup(replacement)
    archive.path.rename(original)
    replacement.rename(archive.path)
    try:
        status(execute(session, cursor=cursor), "unavailable")
    finally:
        archive.path.rename(replacement)
        original.rename(archive.path)
        coordinator.retire(key)


def test_bounded_seeks_ignore_large_unrelated_population(live, monkeypatch):
    archive, traffic = live
    first = capture(traffic, "keep")
    with sqlite3.connect(archive.path) as db:
        db.execute(
            "WITH RECURSIVE t(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM t WHERE x<10000) "
            "INSERT INTO traffic_entries(run_id,worker_run_id,transaction_id,source,created_at,"
            "status_code,record_json) SELECT ?, 'other', 'x-'||x,'proxy','',200,'{}' FROM t",
            (RUN,),
        )
    coordinator, key = issue(archive, ReviewSelection(frozenset({"capture"}), (first,)))
    session = coordinator.open_session(key, AUDITOR, model=Scripted([]))
    connect = sqlite3.connect
    statements = []

    def traced(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", traced)
    (item,) = json.loads(execute(session).content)["observations"]
    assert item["status_code"] == 599
    seeks = [sql for sql in statements if "SELECT status_code FROM traffic_entries" in sql]
    assert len(seeks) == 1 and "WHERE seq=1" in seeks[0]
    assert not any("record_json" in sql for sql in statements)
    coordinator.retire(key)
