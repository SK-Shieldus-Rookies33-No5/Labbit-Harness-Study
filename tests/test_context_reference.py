import json

from base_harness.audit.jsonl import JsonlEventLog
from base_harness.redaction import projected_arguments, public_record_digest, same_recorded_context
from base_harness.tools.transactions import TransactionStore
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
        assert not same_recorded_context(unknown, unknown)
        assert not same_recorded_context(unknown, {})
    assert same_recorded_context({}, {})
