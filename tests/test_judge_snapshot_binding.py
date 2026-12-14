"""Judge snapshot integrity: what may differ between a finding's snapshot and its capture.

Contract owner: judge_cli._snapshot_conflicts. A wrong
answer either drops an honest finding (snapshot_mismatch, observed in run 7bf1258c for
api_internal_info_disclosure_auth_introspect: body.bytes 742 in the snapshot, 709 in the
traffic row, same body text) or admits a snapshot of other bytes.
"""

import copy
import hashlib
import json
from types import SimpleNamespace

import pytest

from base_harness.judge_cli import SELECTION_POLICY, _snapshot_conflicts
from base_harness.redaction import mask_record, public_record_digest, public_transaction

RUN, WORKER, CALL = "run-1", "worker-1", "call-1"
TEXT = '{"engine":"redis","node":"[masked]"}'


def _record(size):
    return {
        "request": {
            "method": "GET",
            "url": "https://target.test/api/auth/introspect",
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "content-type", "value": "application/json"}],
            "body": {"state": "captured", "text": TEXT, "bytes": size, "truncated": False},
        },
        "execution": {"error": None, "redirects": [], "timeout": False},
    }


def _conflicts(snapshot_record, public_record, stored_record):
    row = lambda record: SimpleNamespace(data=json.dumps(record))  # noqa: E731
    snap = {
        "run_id": RUN,
        "worker_run_id": WORKER,
        "call_id": CALL,
        "transaction_id": CALL,
        "masked_transaction": snapshot_record,
    }
    key = WORKER, CALL
    return _snapshot_conflicts(
        snap, {key: row(public_record)}, {key: row(stored_record)}, RUN, WORKER, CALL
    )


WRITER_SIZED = len(TEXT.encode())
WIRE = WRITER_SIZED + 33  # the capture was longer before a secret was masked


def test_identical_copies_do_not_conflict():
    assert not _conflicts(_record(WIRE), _record(WIRE), _record(WIRE))


def test_wire_size_against_a_writer_sized_capture_is_the_same_capture():
    # Archived shape: the traffic writer stored the redacted text's size, the snapshot kept
    # the captured size. Every other field is equal.
    assert not _conflicts(_record(WIRE), _record(WRITER_SIZED), _record(WRITER_SIZED))


def test_size_difference_conflicts_when_the_stored_size_is_a_captured_size():
    # A stored value that is not the stored text's size was captured, so it is compared.
    assert _conflicts(_record(WIRE), _record(WIRE - 1), _record(WIRE - 1))


def _edit(pointer, value):
    def change(record):
        target = record
        for part in pointer[:-1]:
            target = target[part]
        target[pointer[-1]] = value
        return record

    return change


@pytest.mark.parametrize(
    "change",
    [
        _edit(("response", "body", "text"), TEXT.replace("redis", "other")),
        _edit(("response", "body", "truncated"), True),
        _edit(("response", "body", "state"), "truncated"),
        _edit(("response", "body", "bytes"), -1),
        _edit(("response", "body", "bytes"), "742"),
        _edit(("response", "body", "bytes"), True),
        _edit(("response", "status"), 500),
        _edit(("response", "headers"), []),
        _edit(("request", "url"), "https://target.test/api/other"),
        _edit(("execution", "redirects"), ["https://target.test/next"]),
    ],
)
def test_any_other_difference_still_conflicts(change):
    snapshot = change(copy.deepcopy(_record(WIRE)))
    assert _conflicts(snapshot, _record(WRITER_SIZED), _record(WRITER_SIZED))


def test_a_cut_stored_body_never_qualifies():
    stored = _record(WRITER_SIZED)
    stored["response"]["body"]["truncated"] = True
    assert _conflicts(_record(WIRE), _record(WRITER_SIZED), stored)


def test_missing_stored_capture_compares_every_field():
    snap = {
        "run_id": RUN,
        "worker_run_id": WORKER,
        "call_id": CALL,
        "transaction_id": CALL,
        "masked_transaction": _record(WIRE),
    }
    public = {(WORKER, CALL): SimpleNamespace(data=json.dumps(_record(WRITER_SIZED)))}
    assert _snapshot_conflicts(snap, public, {}, RUN, WORKER, CALL)


@pytest.mark.parametrize("key", ["run_id", "worker_run_id", "transaction_id"])
def test_identity_fields_are_never_relaxed(key):
    row = SimpleNamespace(data=json.dumps(_record(WIRE)))
    snap = {
        "run_id": RUN,
        "worker_run_id": WORKER,
        "call_id": CALL,
        "transaction_id": CALL,
        "masked_transaction": _record(WIRE),
    }
    snap[key] = "other" if key != "transaction_id" else CALL
    traffic = {(WORKER, CALL): row}
    call = "another-call" if key == "transaction_id" else CALL
    assert _snapshot_conflicts(snap, traffic, traffic, RUN, WORKER, call)


def test_selection_policy_names_the_rule():
    assert SELECTION_POLICY.startswith("judge-selection-8.")
    assert ".http.<digits>" in SELECTION_POLICY
    assert "no body.bytes key" in SELECTION_POLICY
    assert "body.bytes alone" in SELECTION_POLICY


# Iter58b (run 758938ff): the tool HTTP client records a POST request body with no "bytes".
# The bounded traffic writer added the kept text's size while the unbounded snapshot copy
# had no number, so honest references were omitted as snapshot_mismatch.
POST_TEXT = '{"name":"alice","role":"user"}'


def _post_capture():
    return {
        "transaction_id": CALL,
        "run_id": RUN,
        "request": {
            "method": "POST",
            "url": "https://target.test/api/users",
            "headers": [{"name": "content-type", "value": "application/json"}],
            "body": {"state": "captured", "text": POST_TEXT, "truncated": False},
        },
        "response": {
            "status": 201,
            "headers": [{"name": "content-type", "value": "application/json"}],
            "body": {"state": "captured", "text": TEXT, "bytes": WIRE, "truncated": False},
        },
        "execution": {"error": None, "redirects": [], "timeout": False},
    }


def _post_copies():
    """The snapshot copy and the traffic copy of one capture, as their writers make them."""
    raw = _post_capture()
    snapshot = public_transaction(copy.deepcopy(raw), WORKER)
    traffic = public_transaction(copy.deepcopy(raw), WORKER, max_body_bytes=1 << 20)
    return snapshot, traffic


def test_snapshot_and_traffic_writers_record_the_same_request_body_bytes():
    snapshot, traffic = _post_copies()
    size = len(POST_TEXT.encode())
    assert snapshot["request"]["body"]["bytes"] == size
    assert traffic["request"]["body"]["bytes"] == size
    assert snapshot["request"] == traffic["request"]


def test_writer_keeps_a_captured_size_already_recorded():
    snapshot, _ = _post_copies()
    assert snapshot["response"]["body"]["bytes"] == WIRE


def test_mask_record_does_not_rewrite_an_archived_copy():
    # Re-projecting an archived row must keep its stored representation (and its hash).
    legacy = _post_capture()
    archived = json.dumps(legacy, sort_keys=True).encode()
    projected = mask_record(legacy)
    assert "bytes" not in projected["request"]["body"]
    assert public_record_digest(projected) == hashlib.sha256(archived).hexdigest()


def test_aligned_writer_copies_do_not_conflict():
    snapshot, traffic = _post_copies()
    assert not _conflicts(snapshot, traffic, traffic)


def test_legacy_snapshot_without_request_body_bytes_is_the_same_capture():
    snapshot, traffic = _post_copies()
    snapshot["request"]["body"].pop("bytes", None)
    assert not _conflicts(snapshot, traffic, traffic)


def test_legacy_absence_needs_a_writer_sized_stored_capture():
    snapshot, traffic = _post_copies()
    snapshot["request"]["body"].pop("bytes", None)
    stored = copy.deepcopy(traffic)
    stored["request"]["body"]["bytes"] += 1  # a captured size, not the stored text's size
    assert _conflicts(snapshot, traffic, stored)


@pytest.mark.parametrize("legacy", [False, True], ids=["aligned", "legacy"])
@pytest.mark.parametrize(
    "change",
    [
        _edit(("request", "body", "text"), POST_TEXT.replace("user", "admin")),
        _edit(("request", "body", "state"), "not_applicable"),
        _edit(("request", "body", "truncated"), True),
        _edit(("request", "headers"), []),
        _edit(("request", "method"), "PUT"),
        _edit(("request", "url"), "https://target.test/api/users/2"),
        _edit(("response", "status"), 200),
        _edit(("response", "body", "text"), TEXT.replace("redis", "other")),
        _edit(("execution", "error"), "timeout"),
    ],
)
def test_substantive_request_differences_still_conflict(change, legacy):
    snapshot, traffic = _post_copies()
    if legacy:
        snapshot["request"]["body"].pop("bytes", None)
    assert _conflicts(change(snapshot), traffic, traffic)


@pytest.mark.parametrize("value", [-1, "30", True, None, 1.5])
def test_a_present_snapshot_size_must_still_be_a_non_negative_integer(value):
    snapshot, traffic = _post_copies()
    snapshot["request"]["body"]["bytes"] = value
    assert _conflicts(snapshot, traffic, traffic)


@pytest.mark.parametrize(("text", "invalid"), [("", False), ("x", True), ("한", 3.0)])
def test_equal_numeric_values_cannot_hide_a_wrong_snapshot_size_type(text, invalid):
    # JSON booleans and integral floats can compare equal to a valid Python int.
    traffic = _post_capture()
    traffic["request"]["body"].update(text=text, bytes=len(text.encode()))
    snapshot = copy.deepcopy(traffic)
    assert not _conflicts(snapshot, traffic, traffic)
    snapshot["request"]["body"]["bytes"] = invalid
    assert _conflicts(snapshot, traffic, traffic)


@pytest.mark.parametrize("change", [{"bytes": -1}, {"bytes": None}, {"truncated": 0}])
def test_invalid_body_metadata_conflicts_even_when_both_copies_match(change):
    record = _post_capture()
    record["request"]["body"].update(change)
    assert _conflicts(record, record, record)


def test_legacy_missing_size_cannot_hide_an_invalid_public_size():
    snapshot, traffic = _post_copies()
    snapshot["request"]["body"].pop("bytes")
    public = copy.deepcopy(traffic)
    public["request"]["body"]["bytes"] = -1
    assert _conflicts(snapshot, public, traffic)


def test_tampered_traffic_bytes_conflict_with_a_legacy_snapshot():
    snapshot, traffic = _post_copies()
    snapshot["request"]["body"].pop("bytes", None)
    tampered = copy.deepcopy(traffic)
    tampered["request"]["body"]["text"] = POST_TEXT.replace("alice", "mallory")
    tampered["request"]["body"]["bytes"] = len(tampered["request"]["body"]["text"].encode())
    assert _conflicts(snapshot, tampered, tampered)


@pytest.mark.parametrize("key", ["run_id", "worker_run_id"])
def test_owner_fields_are_never_relaxed_for_a_legacy_snapshot(key):
    snapshot, traffic = _post_copies()
    snapshot["request"]["body"].pop("bytes", None)
    row = SimpleNamespace(data=json.dumps(traffic))
    snap = {
        "run_id": RUN, "worker_run_id": WORKER, "call_id": CALL, "transaction_id": CALL,
        "masked_transaction": snapshot,
    }
    snap[key] = "other"
    tables = {(WORKER, CALL): row}
    assert _snapshot_conflicts(snap, tables, tables, RUN, WORKER, CALL)
