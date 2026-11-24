import json
import re

import pytest

from base_harness.audit.jsonl import JsonlEventLog
from base_harness.redaction import projected_arguments, public_record_digest, same_recorded_context
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import TrafficStore
from base_harness.types import EventType


def test_event_and_transaction_share_only_an_opaque_reference(tmp_path):
    raw = {"auth_context_id": "private-fixture-name", "context_ref": "caller-supplied"}
    with JsonlEventLog(tmp_path / "event", "run-a") as sink:
        sink.emit(EventType.TOOL_CALL, arguments=raw)
    store = TransactionStore()
    store.add("run-a", {"transaction_id": "t", "request": raw})
    store.export("run-a", tmp_path / "tx")
    event, tx = [(tmp_path / name).read_text() for name in ("event", "tx")]
    assert raw["auth_context_id"] not in event + tx and raw["context_ref"] not in event + tx
    left = json.loads(event)["data"]["arguments"]
    right = json.loads(tx)["request"]
    assert same_recorded_context(left, right)
    assert not same_recorded_context(left, projected_arguments(raw, "run-b"))
    other = projected_arguments({"auth_context_id": "other"}, "run-a")
    assert not same_recorded_context(left, other)
    saved = json.loads(tx)
    assert public_record_digest(store.records("run-a")["t"]) == public_record_digest(saved)
    saved["request"]["context_ref"] = other["context_ref"]
    assert public_record_digest(store.records("run-a")["t"]) != public_record_digest(saved)


def test_unavailable_context_is_never_identity_evidence():
    for value in (None, "", "[masked]", "[MASKED]", "[redacted]", "[path]", "user-[masked]"):
        unknown = projected_arguments({"auth_context_id": value}, "r")
        assert unknown == {"auth_context_id": "[masked]"}
        assert not same_recorded_context(unknown, unknown)
        assert not same_recorded_context(unknown, {})
    assert same_recorded_context({}, {})


@pytest.mark.parametrize("scope", ["", " ", "\t\n", 123, True, None, ["x"]])
def test_invalid_projection_scope_cannot_mint_or_retain_reference(scope):
    out = projected_arguments({"auth_context_id": "raw", "context_ref": "cr1-" + "0" * 32}, scope)
    assert out == {"auth_context_id": "[masked]"}
    assert not same_recorded_context(out, out)


class RecordingSink:
    def __init__(self, durable):
        self.durable = durable
        self.get_count = 0
        self.append_scopes = []
        self.fail = False

    def get(self, **kwargs):
        self.get_count += 1
        return self.durable.get(**kwargs)

    def append(
        self, *, run_id, intent_id, worker_run_id, record, source="tool", context_scope=None
    ):
        self.append_scopes.append(context_scope)
        if self.fail:
            raise RuntimeError("write failed")
        return self.durable.append(
            run_id=run_id, intent_id=intent_id, worker_run_id=worker_run_id, record=record,
            source=source, context_scope=context_scope,
        )


def test_event_export_and_sqlite_use_authoritative_run_scope(tmp_path):
    raw = {"auth_context_id": "private-fixture-name", "context_ref": "cr1-" + "0" * 32}
    with TrafficStore(tmp_path / "db") as db:
        sink = RecordingSink(db)
        store = TransactionStore(durable_sink=sink)
        issued = []
        for scope, parent, worker in (
            ("single", "single", "single"), ("a", "parent", "a"),
            ("b", "parent", "b"), ("unbound", "unbound", "metadata"),
        ):
            if parent != scope:
                store.bind_worker(scope, parent, "bound-intent")
            rec = {"transaction_id": "tx", "request": raw, "worker_run_id": worker}
            store.add(scope, rec)
            assert sink.append_scopes[-1] == scope
            row = db.get(parent, worker, "tx")
            assert row.intent_id == ("bound-intent" if parent != scope else "")
            with JsonlEventLog(tmp_path / f"{scope}.event", scope) as event:
                event.emit(EventType.TOOL_CALL, arguments=raw)
            store.export(scope, tmp_path / f"{scope}.tx")
            args = json.loads((tmp_path / f"{scope}.event").read_text())["data"]["arguments"]
            tx = json.loads((tmp_path / f"{scope}.tx").read_text())
            assert args == tx["request"] == store.records(scope)["tx"]["request"]
            assert args == row.record["request"]
            assert args["auth_context_id"] == "[masked]"
            assert re.fullmatch(r"cr1-[0-9a-f]{32}", args["context_ref"])
            assert args["context_ref"] != raw["context_ref"]
            assert all(not same_recorded_context(args, prev) for prev in issued)
            issued.append(args)
        assert sink.get_count == len(sink.append_scopes) == 4
    for output in tmp_path.iterdir():
        assert raw["auth_context_id"].encode() not in output.read_bytes()


def test_invalid_capture_does_not_touch_bucket_or_sink(monkeypatch):
    with TrafficStore(":memory:") as db:
        sink = RecordingSink(db)
        rec = {"transaction_id": "tx"}
        proxy_row = db.append(run_id="r", worker_run_id="w", source="proxy", record=rec)
        # Even a sink reporting an existing proxy row must never see invalid input.
        monkeypatch.setattr(db, "get", lambda **kwargs: proxy_row)
        for store in (TransactionStore(durable_sink=sink), TransactionStore()):
            for invalid in ("", " ", 123, None, []):
                with pytest.raises(ValueError, match="^run_id must be a nonempty string$"):
                    store.add(invalid, {**rec, "worker_run_id": "w"})
                if not isinstance(invalid, list):
                    assert store.ids(invalid) == []
            with pytest.raises(KeyError, match="transaction_id"):
                store.add("r", {})
            for tx in ("", " ", 123, []):
                with pytest.raises(ValueError, match="transaction_id"):
                    store.add("r", {"transaction_id": tx})
            assert store._runs == {}
        assert sink.get_count == 0 and sink.append_scopes == []


def test_durable_failure_does_not_publish_local_capture(tmp_path):
    with TrafficStore(":memory:") as db:
        sink = RecordingSink(db)
        store = TransactionStore(durable_sink=sink)
        sink.fail = True
        with pytest.raises(RuntimeError, match="write failed"):
            store.add("r", {"transaction_id": "tx"})
        assert "r" not in store._runs and store.get("r", "tx") is None
        assert store.records("r") == {}
        assert store.export("r", tmp_path / "tx") == 0 and not (tmp_path / "tx").read_bytes()
        sink.fail = False
        store.add("r", {"transaction_id": "tx"})
        assert store.ids("r") == ["tx"] and len(db.search(run_id="r")) == 1


def test_proxy_dedup_keeps_wire_only_sqlite_and_scoped_local_evidence(tmp_path):
    with TrafficStore(":memory:") as db:
        rec = {"transaction_id": "tx", "request": {"method": "GET"}}
        db.append(run_id="r", worker_run_id="r", source="proxy", record=rec)
        query = "SELECT source, record_json FROM traffic_entries"
        before = [tuple(row) for row in db._conn.execute(query)]
        raw = {"method": "GET", "auth_context_id": "raw"}
        store = TransactionStore(durable_sink=db)
        store.add("r", {**rec, "request": raw})
        with JsonlEventLog(tmp_path / "event", "r") as event:
            event.emit(EventType.TOOL_CALL, arguments=raw)
        store.export("r", tmp_path / "tx")
        args = json.loads((tmp_path / "event").read_text())["data"]["arguments"]
        assert args == json.loads((tmp_path / "tx").read_text())["request"]
        assert args == store.records("r")["tx"]["request"] and "context_ref" in args
        assert [tuple(row) for row in db._conn.execute(query)] == before
        [(source, wire)] = before
        assert source == "proxy" and json.loads(wire)["request"] == rec["request"]
