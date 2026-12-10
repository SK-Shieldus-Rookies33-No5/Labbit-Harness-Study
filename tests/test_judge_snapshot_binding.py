"""Judge snapshot integrity: what may differ between a finding's snapshot and its capture.

Contract owner: judge_cli._snapshot_conflicts (selection policy judge-selection-5). A wrong
answer either drops an honest finding (snapshot_mismatch, observed in run 7bf1258c for
api_internal_info_disclosure_auth_introspect: body.bytes 742 in the snapshot, 709 in the
traffic row, same body text) or admits a snapshot of other bytes.
"""

import copy
import json
from types import SimpleNamespace

import pytest

from base_harness.judge_cli import SELECTION_POLICY, _snapshot_conflicts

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
    assert SELECTION_POLICY.startswith("judge-selection-5.")
    assert "body.bytes alone" in SELECTION_POLICY
