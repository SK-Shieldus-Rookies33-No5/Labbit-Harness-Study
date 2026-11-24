"""The general archive projection has a fixed, run-local output allowlist."""

import json

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.model import ScriptedClient
from base_harness.run_db import RunDB
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.run_archive import run_archive_tools
from base_harness.traffic.store import TrafficStore
from base_harness.types import ToolContext


def test_general_archive_tools_expose_only_allowlisted_fields(tmp_path):
    secret = "private-evidence-sentinel"
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("run-a")
    with TrafficStore(archive.path) as traffic:
        traffic.append(
            run_id="run-a", worker_run_id=secret, source="proxy",
            record={
                "transaction_id": secret,
                "request": {"url": f"https://example.test/{secret}"},
                "response": {"status": 200, "body": {"text": secret}},
            },
        )
    archive.append_events([{"seq": 1, "run_id": "run-a", "intent_id": secret,
                           "event": "engine_run_started", "ts": secret, "data": {"text": secret}}])
    archive.publish("run-a", 0, {"run_id": "run-a", "revision": 0, "note": secret},
                    json.dumps({"evidence": secret}).encode(), secret.encode(), previous=None)

    registry = ToolRegistry(allow_run_archive=True)
    registry.register_all(run_archive_tools(archive.path, "run-a"))
    context = ToolContext(secret, "call")  # Worker ID is not an archive selector.
    capture = json.loads(registry.get("capture_explorer").handler({}, context).content)
    events = json.loads(registry.get("run_db_read").handler({"query": "events"}, context).content)
    revisions = json.loads(registry.get("run_db_read").handler(
        {"query": "revisions"}, context).content)
    summary = json.loads(registry.get("run_db_read").handler({"query": "summary"}, context).content)

    assert capture == {"status": "ok", "observations": [{"seq": 1, "status_code": 200}],
                       "next_cursor": None}
    assert events == {"status": "ok", "events": [{"seq": 1, "kind": "engine_run_started"}],
                      "next_cursor": None}
    assert revisions == {"status": "ok", "revisions": [{"revision": 0}],
                         "next_cursor": None}
    assert summary == {"status": "missing"}
    assert secret not in json.dumps((capture, events, revisions, summary))


def test_archive_tools_do_not_follow_model_selected_run(tmp_path):
    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("run-a")
    specs = run_archive_tools(archive.path, "run-b")
    result = specs[0].handler({}, ToolContext("run-a", "call"))
    assert result.is_error
    assert result.content == '{"status":"unavailable"}'


def test_iterative_general_planner_and_worker_receive_archive_tools(tmp_path):
    from base_harness.types import ObjectiveSpec

    harness = Harness(HarnessConfig(log_dir=tmp_path), model=ScriptedClient([]))
    engine = harness._build_engine(
        ObjectiveSpec("inspect"), tmp_path / "run-a", planner_model=None,
        revalidator=None, exporter=None,
    )
    for catalog in (engine._planner._catalog, engine._worker._registry):
        assert {"capture_explorer", "run_db_read"} <= set(catalog.names())
