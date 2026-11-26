import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest

from base_harness.approval_candidate import (
    ApprovalCandidateError,
    ApprovalCandidateTrafficRow,
    ApprovalPublicationCandidate,
    validate_approval_publication_candidate,
)
from base_harness.run_db import MAX_EVENT, MAX_REPORT

_RUN = "fixed-run"
_VERSION = "approval-workflow-v1"
_UTC = "2026-11-27T00:00:00Z"
_PROJECTION = "publication_projection_mismatch"
_METADATA = "publication_metadata_invalid"
_MARKDOWN = "publication_markdown_invalid"


def _raw(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _inline(identifier, worker, data):
    return {"id": identifier, "worker_run_id": worker, "data": data, "sha256": _sha(_raw(data))}


def _fixture(*, corrected=False, empty_supply=False):
    objective = {"goal": "local fixture", "required_work": {}}
    criteria = _raw(objective)
    criteria_hash = _sha(criteria)
    cutoff = 3
    first_id = _sha(_raw([
        _VERSION, "initial", _RUN, criteria_hash, cutoff, "completed", "planner_completed", None,
    ]))
    revision = int(corrected)
    decision = {
        "id": first_id, "parent": "", "run": _RUN, "version": _VERSION,
        "criteria_hash": criteria_hash, "cutoff": cutoff, "status": "completed",
        "stop_reason": "planner_completed", "deadline_phase": None, "assessment": "complete",
        "objective_outcome": "achieved", "reason": "verified", "reasons": [],
        "work_items": [], "unfinished": [],
    }
    if corrected:
        request = "01" * 16
        decision.update(
            id=_sha(_raw([_VERSION, "correction", _RUN, first_id, request])),
            parent=first_id, assessment="incomplete", objective_outcome="incomplete",
            correction={
                "kind": "operator_downgrade", "request_id": request, "note_sha256": "a" * 64,
            },
        )
    record = b'{ "response": {"status": 200}, "request": {"method": "GET"} }'
    supply = {
        "traffic": {"status": "complete", "items": [{
            "id": "tx-1", "worker_run_id": "worker-1", "sha256": _sha(_raw(json.loads(record))),
        }]},
        "snapshot": {"status": "partial", "items": [_inline("snapshot-1", None, {
            "snapshot_id": "snapshot-1", "run_id": _RUN, "worker_run_id": None,
        })]},
        "worker_summary": {"status": "complete", "items": [_inline("worker-1", "worker-1", {
            "worker_run_id": "worker-1", "count": 1,
        })]},
    }
    rows = (ApprovalCandidateTrafficRow(
        run_id=_RUN, transaction_id="tx-1", worker_run_id="worker-1", created_at=_UTC,
        record_json=record, method="GET", status_code=200,
    ),)
    if empty_supply:
        supply = {
            kind: {"status": "complete" if kind == "traffic" else "unavailable", "items": []}
            for kind in supply
        }
        rows = ()
    document = {
        "schema_version": "base-harness-approval-workflow-rev-1", "revision": revision,
        "run_id": _RUN, "generated_at": _UTC, "settlement": decision, "objective": objective,
        "work_records": {}, "work_record_refs": {}, "reviewed_evidence_supply": supply,
    }
    lines = [
        "# 고정 보고서", f"- **목표 결과:** `{decision['objective_outcome']}`",
        f"- **판정:** `{decision['id']}` · `{decision['assessment']}` · verified", "## 공개 근거",
    ]
    if corrected:
        lines.extend(["## 운영자 정정 · 1", f"operator_downgrade `{'a' * 64}`"])
    markdown = ("\r\n".join(lines) + "\r\n").encode()
    json_blob = json.dumps(document, ensure_ascii=False, indent=2).encode() + b"\r\n"
    meta = _raw({
        "run_id": _RUN, "revision": revision, "created_at": _UTC, "decision_id": decision["id"],
        "json_sha256": _sha(json_blob), "markdown_sha256": _sha(markdown),
    })
    return ApprovalPublicationCandidate(
        run=_RUN, revision=revision, previous_revision=0 if corrected else None,
        parent_id=decision["parent"], decision_id=decision["id"], criteria=criteria,
        criteria_hash=criteria_hash, cutoff=cutoff, frozen_supply=_raw(supply), traffic_rows=rows,
        decision_body=_raw(decision), metadata=meta, json_blob=json_blob, markdown_blob=markdown,
    )


def _rewrite(candidate, *, document=None, markdown=None, **changes):
    meta = json.loads(candidate.metadata)
    if document is not None:
        changes["json_blob"] = _raw(document)
        meta["json_sha256"] = _sha(changes["json_blob"])
    if markdown is not None:
        changes["markdown_blob"] = markdown
        meta["markdown_sha256"] = _sha(markdown)
    return replace(candidate, metadata=_raw(meta), **changes)


@pytest.mark.parametrize(("corrected", "empty_supply"), [
    (False, False), (True, False), (False, True),
])
def test_fixed_publication_candidate_validates_without_sqlite(corrected, empty_supply, monkeypatch):
    candidate = _fixture(corrected=corrected, empty_supply=empty_supply)
    before = (
        candidate.json_blob, candidate.markdown_blob, candidate.metadata, candidate.traffic_rows,
    )

    def unexpected_connection(*args, **kwargs):
        raise AssertionError("candidate validation opened SQLite")

    monkeypatch.setattr(sqlite3, "connect", unexpected_connection)
    assert validate_approval_publication_candidate(candidate) is None
    assert (
        candidate.json_blob, candidate.markdown_blob, candidate.metadata, candidate.traffic_rows,
    ) == before


@pytest.mark.parametrize(("damage", "code"), [
    ("missing", _PROJECTION), ("first_number", _PROJECTION), ("negative_number", _PROJECTION),
    ("next_number", _PROJECTION), ("revision_priority", "publication_revision_limit"),
    ("json_size", "publication_report_too_large"),
    ("markdown_size", "publication_report_too_large"),
    ("metadata_size", _METADATA), ("metadata_json", _METADATA), ("timestamp", _METADATA),
    ("json_hash", _METADATA), ("markdown_hash", _METADATA), ("candidate_id", _METADATA),
    ("criteria", _PROJECTION), ("cutoff", _PROJECTION), ("parent", _PROJECTION),
    ("decision_encoding", _PROJECTION), ("decision_both", _PROJECTION),
    ("work_record", _PROJECTION),
    ("frozen_supply", _PROJECTION), ("supply_both_hash", _PROJECTION),
    ("supply_both_owner", _PROJECTION), ("rows_missing", _PROJECTION),
    ("row_bytes", _PROJECTION), ("row_owner", _PROJECTION), ("rows_duplicate", _PROJECTION),
    ("metadata_priority", _METADATA), ("projection_priority", _PROJECTION),
    ("markdown_rehashed", _MARKDOWN),
])
def test_candidate_projection_rejects_damage_without_writes(tmp_path, monkeypatch, damage, code):
    original = _fixture(corrected=damage in ("next_number", "parent"))
    candidate = _damage(original, damage)
    # Two independent local stores stand in for the caller's private and public databases.
    for name in ("private.sqlite3", "public.sqlite3"):
        with closing(sqlite3.connect(tmp_path / name)) as db, db:
            db.execute("CREATE TABLE records(value BLOB)")
            db.execute("INSERT INTO records VALUES (?)", (original.json_blob,))
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}

    def unexpected_connection(*args, **kwargs):
        raise AssertionError("candidate validation opened SQLite")

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", unexpected_connection)
        with pytest.raises(ApprovalCandidateError) as caught:
            validate_approval_publication_candidate(candidate)
    assert caught.value.code == code
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


def _damage(candidate, case):
    document = json.loads(candidate.json_blob)
    supply = document["reviewed_evidence_supply"]
    row = candidate.traffic_rows[0]
    if case == "missing":
        return None
    if case in ("first_number", "negative_number", "next_number"):
        return replace(candidate, revision={"first_number": 1, "negative_number": -1,
                                            "next_number": 2}[case])
    if case in ("revision_priority", "json_size", "markdown_size"):
        oversized = b"x" * (MAX_REPORT + 1)
        if case == "revision_priority":
            return replace(candidate, revision=10000, json_blob=oversized)
        return replace(candidate, metadata=b"invalid", **{f"{case[:-5]}_blob": oversized})
    if case in ("metadata_size", "metadata_json"):
        raw = b" " * (MAX_EVENT + 1) if case == "metadata_size" else b"{}"
        return replace(candidate, metadata=raw)
    if case == "timestamp":
        document["generated_at"] = "other"
        return _rewrite(candidate, document=document)
    if case in ("json_hash", "markdown_hash"):
        field = case.replace("_hash", "_blob")
        return replace(candidate, **{field: getattr(candidate, field) + b" "})
    if case == "candidate_id":
        return replace(candidate, decision_id="c" * 64)
    if case == "criteria":
        return replace(candidate, criteria=b"{}")
    if case in ("cutoff", "parent", "decision_encoding"):
        change = {"cutoff": {"cutoff": 4}, "parent": {"parent_id": "b" * 64},
                  "decision_encoding": {"decision_body": candidate.decision_body + b" "}}
        return replace(candidate, **change[case])
    if case == "decision_both":
        document["settlement"]["cutoff"] = 4
        return _rewrite(candidate, document=document, decision_body=_raw(document["settlement"]))
    if case == "work_record":
        document["work_records"]["foreign"] = {}
        return _rewrite(candidate, document=document)
    if case == "frozen_supply":
        supply["snapshot"]["status"] = "complete"
        return _rewrite(candidate, document=document)
    if case in ("supply_both_hash", "supply_both_owner"):
        snapshot = supply["snapshot"]["items"][0]
        if case == "supply_both_owner":
            snapshot["data"]["run_id"] = "foreign"
            snapshot["sha256"] = _sha(_raw(snapshot["data"]))
        else:
            snapshot["data"]["count"] = 1
        return _rewrite(candidate, document=document, frozen_supply=_raw(supply))
    if case == "rows_duplicate":
        supply["traffic"]["items"].append(supply["traffic"]["items"][0] | {"id": "tx-2"})
        return _rewrite(candidate, document=document, frozen_supply=_raw(supply),
                        traffic_rows=(row, row))
    if case in ("rows_missing", "row_bytes", "row_owner"):
        rows = {
            "rows_missing": (), "row_bytes": (replace(row, record_json=b"{}"),),
            "row_owner": (replace(row, run_id="foreign"),),
        }
        return replace(candidate, traffic_rows=rows[case])
    markdown = candidate.markdown_blob.replace(b"achieved", b"failed")
    if case == "metadata_priority":
        return replace(candidate, markdown_blob=markdown, cutoff=4)
    return _rewrite(candidate, markdown=markdown, cutoff=4 if case == "projection_priority" else 3)
