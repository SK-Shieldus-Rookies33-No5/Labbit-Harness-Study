import json

import pytest

from base_harness.capture_graph_review import review_capture_graph
from base_harness.model import ScriptedClient
from base_harness.run_db import RunDB
from base_harness.settlement import Criteria, SettlementStore
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


def archive(tmp_path):
    db = RunDB(tmp_path / "job.db")
    db.initialize("job")
    ledger = SettlementStore(db.path)
    ledger.start("job", Criteria(()))
    ledger.settle("job", "completed", "planner_completed")
    with db.connect(write=True) as conn:
        conn.execute("CREATE TABLE traffic_entries(seq INTEGER PRIMARY KEY, run_id, worker_run_id,"
                     "transaction_id, source, record_json)")
        record = json.dumps({"response": {"status": 200, "body": {"text": "PRIVATE BODY"}}})
        conn.executemany("INSERT INTO traffic_entries VALUES(?, 'job','w',?,'proxy',?)",
                         [(1, "first", record), (2, "second", record)])
    return db


def read(after=0, **extra):
    args = {"after": after, "limit": 1, **extra}
    call = ToolCall("call", "read_capture_graph", args)
    return ModelResponse(Message("assistant", tool_calls=(call,)), FinishReason.TOOL_CALLS)


def finish(text):
    return ModelResponse(Message("assistant", text), FinishReason.STOP)


def unfence(content, call_id="call"):
    header, opening, *body, closing = content.split("\n")
    assert header == f"[call_id={call_id} status=ok]"
    label, boundary = opening.removeprefix("<<<").removesuffix(">>>").split(" ")
    assert label == "UNTRUSTED_TOOL_OUTPUT" and len(boundary) == 16
    assert closing == f"<<<END_UNTRUSTED_TOOL_OUTPUT {boundary}>>>"
    return json.loads("\n".join(body)), boundary


def test_planner_delegates_and_worker_reads_independent_page(tmp_path):
    db = archive(tmp_path)
    original = db.path.read_bytes()
    model = ScriptedClient([read(), finish('["provenance"]'), read(1), finish("출처 대조")])
    result = review_capture_graph(db, model)
    assert result["planner_pages"][0]["next_after"] == 1
    assert result["reports"]["provenance"]["pages"][0]["next_after"] == 2
    for step, tx in ((1, "first"), (3, "second")):
        msgs, schemas = model.calls[step]
        assert [s["function"]["name"] for s in schemas] == ["read_capture_graph"]
        page, boundary = unfence(msgs[-1].content)
        assert f"END_UNTRUSTED_TOOL_OUTPUT {boundary}" in msgs[0].content
        assert page["edges"][0]["provenance"] == {
            "run_id": "job", "worker_run_id": "w", "transaction_id": tx,
        }
        assert "PRIVATE BODY" not in str(msgs)
    assert db.path.read_bytes() == original


def test_model_cannot_select_database(tmp_path):
    with pytest.raises(ValueError, match="invalid capture graph read"):
        review_capture_graph(archive(tmp_path), ScriptedClient([read(database="other.db")]))
