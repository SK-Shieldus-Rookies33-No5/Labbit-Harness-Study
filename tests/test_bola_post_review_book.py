"""Trusted POST reviews bind the existing one-use sender and case gates."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from base_harness.bola_post_gate import (
    BolaPostGate,
    ExactPostGrant,
    SourcePostPreview,
    prepared_request_digest,
)
from base_harness.report.exporter import render_report_json
from base_harness.run_db import SCHEMA, VERSION, RunDB
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.observed_post import (
    CrossPostPreview,
    ObservedPostCase,
    ObservedPostCaseReview,
    OperatorCrossApproval,
    OperatorPostReviewBook,
    _digest,
)
from base_harness.tools.builtin.bola.post_review_ledger import PostReviewLedger
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    RunLifecycleStatus,
    Verdict,
)

URL = "https://site.test/api/accounts/alias"
HEADERS = (("Content-Type", "application/json"), ("Authorization", "Bearer B"))
REVIEWER_DIGEST = "d" * 64


def _expiry():
    return datetime.now(UTC) + timedelta(hours=1)


def _headers(principal_id: str):
    return (("Content-Type", "application/json"),
            ("Authorization", f"Bearer {principal_id}"))


def _grant(
    call_id: str, purpose: str, body: bytes, *, run_id: str = "source-worker",
    context_id: str = "b", principal_id: str = "B", source_sha256: str = "",
    source_transaction_id: str = "", required_restore_call_id: str = "",
    source_side_effect_free: bool = False, expires_at: datetime | None = None,
) -> ExactPostGrant:
    return ExactPostGrant(
        run_id=run_id, call_id=call_id, purpose=purpose, method="POST", url=URL,
        body_sha256=hashlib.sha256(body).hexdigest(),
        request_sha256=prepared_request_digest(
            "POST", URL, _headers(principal_id), body,
        ),
        principal_id=principal_id, auth_context_id=context_id,
        auth_snapshot_id="snapshot-B" if context_id == "b" else "snapshot-A",
        source_transaction_id=source_transaction_id, source_sha256=source_sha256,
        candidate_id="candidate", selector="/account_id",
        required_restore_call_id=required_restore_call_id,
        source_side_effect_free=source_side_effect_free,
        expires_at=(expires_at or _expiry()).isoformat(),
    )


def _case() -> ObservedPostCase:
    return ObservedPostCase(
        case_id="candidate", run_id="case-worker", source_transaction_id="source",
        source_sha256="a" * 64,
        owner_read_transaction_id="owner-read",
        requester_read_transaction_id="requester-read",
        owner_restore_transaction_id="owner-inverse",
        owner_restore_sha256="b" * 64,
        owner_identity_transaction_id="owner-me",
        requester_identity_transaction_id="requester-me",
        owner_principal_id="A", requester_principal_id="B",
        identity_pointer="/principal", owner_context_id="a",
        requester_context_id="b", owner_object_id="A", requester_object_id="B",
        object_pointer="/account_id", version_pointer="/version",
        audit_pointer="/audit", mutation={"location": "json", "pointer": "/account_id"},
        cross_call_id="cross", restore_call_id="owner-restore",
        policy_evidence_ref="operator-reviewed-policy", policy_complete=True,
        isolated_object=True, unique_test_value="unique-test-value",
        expected_final_sha256="c" * 64,
        source_b_pre_id="b-pre", source_b_post_id="b-post",
        source_b_final_id="b-final", source_may_change=False,
        requester_object_url="https://site.test/api/accounts/B",
        source_worker_run_id="source-worker",
    )


def test_empty_review_book_grants_nothing():
    book = OperatorPostReviewBook()
    preview = SourcePostPreview(
        "run", "source", "POST", URL, "0" * 64, "1" * 64,
        "b", "snapshot-B", HEADERS, b"{}",
    )
    assert book.review_source(preview) is None
    with pytest.raises(ValueError):
        book.add_case(_case(), approval_ref="case-ref")


def test_reviewed_source_case_and_cross_are_exactly_bound(tmp_path):
    book = OperatorPostReviewBook(tmp_path / "post-review.sqlite3", run_id="parent")
    source_body = b'{"account_id":"B","value":"unique-test-value"}'
    source = _grant("source", "source", source_body, source_side_effect_free=True)
    book.add_source_bundle(
        source, None, approval_ref="source-ref", reviewer_digest=REVIEWER_DIGEST,
        expires_at=datetime.fromisoformat(source.expires_at),
    )
    preview = SourcePostPreview(
        source.run_id, source.call_id, "POST", URL, source.body_sha256,
        source.request_sha256, "b", "snapshot-B", HEADERS, source_body,
    )
    assert book.review_source(preview) == (source,)
    assert book.review_source(replace(preview, request_sha256="0" * 64)) is None
    with pytest.raises(ValueError):
        book.add_source_bundle(
            source, None, approval_ref="source-ref", reviewer_digest=REVIEWER_DIGEST,
            expires_at=datetime.fromisoformat(source.expires_at),
        )

    case = _case()
    book.add_case(
        case, approval_ref="case-ref", reviewer_digest=REVIEWER_DIGEST,
        expires_at=datetime.fromisoformat(source.expires_at),
    )
    capsule = SimpleNamespace(
        source_worker_id="source-worker", source_call_id="source",
        source_sha256=case.source_sha256,
    )
    review = ObservedPostCaseReview(
        "candidate", "case-worker",
        frozenset({"owner-read", "requester-read", "owner-inverse"}),
        capsule, TransactionStore(), AuthContextStore(),
    )
    assert book.review_case(review) == case
    assert book.review_case(replace(review, selected_candidate_id="other")) is None
    assert book.review_case(replace(review, evidence_ids=frozenset())) is None

    owner_state = {"account_id": "A", "value": "old", "version": 1}
    requester_state = {"account_id": "B", "value": "old", "version": 1}
    cross_body = b'{"account_id":"A","value":"unique-test-value"}'
    restore_body = b'{"account_id":"A","value":"old"}'
    cross = _grant(
        "cross", "cross", cross_body, run_id="case-worker",
        source_sha256=case.source_sha256, source_transaction_id="source",
    )
    restore = _grant(
        "owner-restore", "owner_restore", restore_body, run_id="case-worker",
        context_id="a", principal_id="A", source_sha256=case.source_sha256,
        source_transaction_id="source",
        expires_at=datetime.fromisoformat(cross.expires_at),
    )
    book.add_cross_approval(OperatorCrossApproval(
        case_id="candidate", owner_pre_call_id="owner-pre",
        requester_own_call_id="requester-own",
        owner_state_sha256=_digest(owner_state),
        requester_state_sha256=_digest(requester_state),
        cross=cross, owner_restore=restore, approval_ref="cross-ref",
    ), reviewer_digest=REVIEWER_DIGEST,
        expires_at=datetime.fromisoformat(cross.expires_at))
    cross_preview = CrossPostPreview(
        case, "owner-pre", "requester-own", owner_state, requester_state,
        {"method": "POST", "url": URL, "body": cross_body.decode(),
         "auth_context_id": "b"},
        {"method": "POST", "url": URL, "body": restore_body.decode(),
         "auth_context_id": "a"},
    )
    assert book.review_cross(cross_preview) == (cross, restore)
    assert book.review_cross(replace(
        cross_preview, cross_args={**cross_preview.cross_args, "body": "changed"}
    )) is None
    assert book.review_cross(replace(cross_preview, owner_state={"value": "changed"})) is None


def test_source_restore_bundle_must_be_exactly_two_one_use_grants(tmp_path):
    body = b'{"account_id":"B","value":"new"}'
    restore_body = b'{"account_id":"B","value":"old"}'
    source = _grant(
        "source", "source", body, required_restore_call_id="b-restore",
    )
    restore = _grant(
        "b-restore", "requester_restore", restore_body,
        source_sha256=source.request_sha256, source_transaction_id="source",
        expires_at=datetime.fromisoformat(source.expires_at),
    )
    book = OperatorPostReviewBook(tmp_path / "post-review.sqlite3", run_id="parent")
    with pytest.raises(ValueError):
        book.add_source_bundle(
            source, None, approval_ref="incomplete", reviewer_digest=REVIEWER_DIGEST,
            expires_at=datetime.fromisoformat(source.expires_at),
        )
    with pytest.raises(ValueError):
        book.add_source_bundle(
            source, replace(restore, auth_snapshot_id="other"), approval_ref="wrong",
            reviewer_digest=REVIEWER_DIGEST,
            expires_at=datetime.fromisoformat(source.expires_at),
        )
    book.add_source_bundle(
        source, restore, approval_ref="source-and-restore",
        reviewer_digest=REVIEWER_DIGEST,
        expires_at=datetime.fromisoformat(source.expires_at),
    )
    gate = BolaPostGate([URL], source_grant_reviewer=book.review_source)
    assert gate.check(
        channel="tool", run_id="source-worker", call_id="source", method="POST",
        url=URL, headers=HEADERS, body=body, auth_context_id="b",
        auth_snapshot_id="snapshot-B", principal_id="B",
    )
    assert gate.grant_for("source-worker", "b-restore") == restore

    extra = replace(restore, call_id="extra")
    bad_gate = BolaPostGate(
        [URL], source_grant_reviewer=lambda _: (source, restore, extra),
    )
    assert not bad_gate.check(
        channel="tool", run_id="source-worker", call_id="source", method="POST",
        url=URL, headers=HEADERS, body=body, auth_context_id="b",
        auth_snapshot_id="snapshot-B", principal_id="B",
    )
    assert bad_gate.grant_for("source-worker", "source") is None
    assert bad_gate.grant_for("source-worker", "extra") is None


def test_private_review_ledger_survives_detached_sqlite_and_binds_dispatch(tmp_path):
    db_path = tmp_path / "run" / "post-review.sqlite3"
    db_path.parent.mkdir()
    book = OperatorPostReviewBook(db_path, run_id="parent")
    body = b'{"account_id":"B","value":"unique-test-value"}'
    source = _grant("source", "source", body, source_side_effect_free=True)
    expected_request_hash = source.request_sha256
    expected_body_hash = hashlib.sha256(body).hexdigest()
    expected_url_hash = hashlib.sha256(URL.encode()).hexdigest()
    expected_snapshot_hash = hashlib.sha256(b"snapshot-B").hexdigest()
    book.add_source_bundle(
        source, None, approval_ref="review-source-1",
        reviewer_digest=REVIEWER_DIGEST,
        expires_at=datetime.fromisoformat(source.expires_at),
    )
    with pytest.raises(ValueError):
        OperatorPostReviewBook(db_path, run_id="another-run")
    audit_id = book.audit_id_for("source", "source-worker", "source")
    assert len(audit_id) == 64
    assert os.stat(db_path).st_mode & 0o777 == 0o600

    gate = BolaPostGate([URL], [source])
    assert not book.record_gate_dispatch("source", source, gate)
    assert gate.check(
        channel="tool", run_id="source-worker", call_id="source",
        method="POST", url=URL, headers=HEADERS, body=body,
        auth_context_id="b", auth_snapshot_id="snapshot-B", principal_id="B",
    )
    assert not book.record_gate_dispatch("source", source, gate)
    assert gate.check(
        channel="proxy", run_id="source-worker", call_id="source",
        method="POST", url=URL, headers=HEADERS, body=body,
    )
    assert book.record_gate_dispatch("source", source, gate)

    detached = tmp_path / "detached.sqlite3"
    shutil.copy2(db_path, detached)
    with sqlite3.connect(detached) as db:
        row = db.execute(
            """SELECT run_id, stage, candidate_id, case_id, source_transaction_id,
                      approval_ref, reviewer_digest, reviewed_at, expires_at,
                      payload_sha256, payload_json
               FROM post_operator_reviews WHERE audit_id = ?""", (audit_id,),
        ).fetchone()
        dispatch = db.execute(
            """SELECT worker_run_id, call_id, request_sha256,
                      sender_sent_at, proxy_sent_at
               FROM post_gate_dispatches WHERE audit_id = ?""", (audit_id,),
        ).fetchone()
    assert row is not None
    assert row[:7] == (
        "parent", "source", "candidate", "candidate", "source",
        "review-source-1", REVIEWER_DIGEST,
    )
    assert datetime.fromisoformat(row[7]) < datetime.fromisoformat(row[8])
    assert row[9] == hashlib.sha256(row[10].encode()).hexdigest()
    saved_grant = json.loads(row[10])["grants"][0]
    assert saved_grant["request_sha256"] == expected_request_hash
    assert saved_grant["body_sha256"] == expected_body_hash
    assert saved_grant["url_sha256"] == expected_url_hash
    assert saved_grant["auth_snapshot_sha256"] == expected_snapshot_hash
    assert dispatch is not None
    assert dispatch[:3] == ("source-worker", "source", expected_request_hash)
    assert dispatch[3] and dispatch[4]
    assert b"Bearer B" not in detached.read_bytes()
    assert body not in detached.read_bytes()


def test_detached_ledger_binds_source_case_cross_and_owner_restore(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    db_path = run_dir / "post-review.sqlite3"
    book = OperatorPostReviewBook(db_path, run_id="parent")
    source_body = b'{"account_id":"B","value":"unique-test-value"}'
    source = _grant("source", "source", source_body, source_side_effect_free=True)
    expiry = datetime.fromisoformat(source.expires_at)
    book.add_source_bundle(
        source, None, approval_ref="source-approval",
        reviewer_digest=REVIEWER_DIGEST, expires_at=expiry,
    )
    case = _case()
    book.add_case(
        case, approval_ref="case-approval", reviewer_digest=REVIEWER_DIGEST,
        expires_at=expiry,
    )
    cross_body = b'{"account_id":"A","value":"unique-test-value"}'
    restore_body = b'{"account_id":"A","value":"old"}'
    cross = _grant(
        "cross", "cross", cross_body, run_id="case-worker",
        source_sha256=case.source_sha256, source_transaction_id="source",
        expires_at=expiry,
    )
    restore = _grant(
        "owner-restore", "owner_restore", restore_body,
        run_id="case-worker", context_id="a", principal_id="A",
        source_sha256=case.source_sha256, source_transaction_id="source",
        expires_at=expiry,
    )
    owner_state = {"account_id": "A", "version": 1}
    own_state = {"account_id": "B", "version": 1}
    book.add_cross_approval(OperatorCrossApproval(
        "candidate", "owner-pre", "own-pre", _digest(owner_state),
        _digest(own_state), cross, restore, "cross-approval",
    ), reviewer_digest=REVIEWER_DIGEST, expires_at=expiry)
    expected_ids = {
        stage: book.audit_id_for(stage, worker, identifier)
        for stage, worker, identifier in (
            ("source", "source-worker", "source"),
            ("case", "case-worker", "candidate"),
            ("cross", "case-worker", "candidate"),
        )
    }
    assert all(len(value) == 64 for value in expected_ids.values())
    assert len(set(expected_ids.values())) == 3
    ref_args = ("case-worker", "candidate", "source-worker", "source",
                "cross", "owner-restore")
    assert book.public_audit_refs(*ref_args) is None

    gate = BolaPostGate([URL], [source, cross, restore])
    for grant, body in (
        (source, source_body), (cross, cross_body), (restore, restore_body),
    ):
        args = dict(
            run_id=grant.run_id, call_id=grant.call_id, method="POST",
            url=grant.url, headers=_headers(grant.principal_id), body=body,
        )
        assert gate.check(
            channel="tool", **args, auth_context_id=grant.auth_context_id,
            auth_snapshot_id=grant.auth_snapshot_id,
            principal_id=grant.principal_id,
        )
        assert gate.check(channel="proxy", **args)
        assert book.record_gate_dispatch(
            "source" if grant.purpose == "source" else "cross", grant, gate,
        )
    public = book.public_audit_refs(*ref_args)
    assert public is not None
    assert public["source_review_id"] == expected_ids["source"]
    assert public["case_review_id"] == expected_ids["case"]
    assert public["cross_review_id"] == expected_ids["cross"]
    assert set(public["dispatches"]) == {"source", "cross", "owner_restore"}
    assert all(
        len(item["dispatch_sha256"]) == 64
        for item in public["dispatches"].values()
    )
    assert book.public_audit_refs(*ref_args[:-1], "wrong-restore") is None
    detached = tmp_path / "review-detached.sqlite3"
    shutil.copy2(db_path, detached)
    detached_ledger = PostReviewLedger(detached, "parent")
    assert detached_ledger.public_dispatch_ref(expected_ids["cross"], cross) == (
        public["dispatches"]["cross"]
    )
    with sqlite3.connect(detached) as db:
        rows = db.execute(
            """SELECT stage, approval_ref, reviewer_digest, payload_sha256,
                      payload_json FROM post_operator_reviews ORDER BY stage"""
        ).fetchall()
        dispatches = db.execute(
            """SELECT audit_id, worker_run_id, call_id, request_sha256
               FROM post_gate_dispatches ORDER BY call_id"""
        ).fetchall()
    assert [(row[0], row[1]) for row in rows] == [
        ("case", "case-approval"), ("cross", "cross-approval"),
        ("source", "source-approval"),
    ]
    assert all(row[2] == REVIEWER_DIGEST for row in rows)
    assert all(row[3] == hashlib.sha256(row[4].encode()).hexdigest() for row in rows)
    assert set(dispatches) == {
        (expected_ids["source"], "source-worker", "source", source.request_sha256),
        (expected_ids["cross"], "case-worker", "cross", cross.request_sha256),
        (expected_ids["cross"], "case-worker", "owner-restore",
         restore.request_sha256),
    }
    assert b"Bearer A" not in detached.read_bytes()
    assert b"Bearer B" not in detached.read_bytes()
    assert source_body not in detached.read_bytes()
    assert cross_body not in detached.read_bytes()

    # Copy the closed private audit and a published public revision separately.
    # Their exact IDs and dispatch hashes must still join after restoration.
    finding = Finding(
        check="bola", verdict=Verdict.REVIEW, title="POST audit", target=URL,
        rationale="Only the reviewed local POST case is recorded",
        collection={"operator_post_audit": public},
    )
    public_bytes = render_report_json(EngineRunResult(
        "parent", ObjectiveSpec("Check BOLA POST"),
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED,
        ExplorationState("parent", findings=(finding,)),
    )).encode()
    report_path = tmp_path / "public-writer.sqlite3"
    with sqlite3.connect(report_path) as db:
        db.executescript(SCHEMA)
        db.execute("INSERT INTO archive(singleton,run,version,head) VALUES(1,?,?,0)",
                   ("parent", VERSION))
        db.execute("INSERT INTO public_reports VALUES(?,?,?,?)", (
            0, json.dumps({"run_id": "parent", "revision": 0}), public_bytes,
            b"# POST audit\n",
        ))
    detached_public = tmp_path / "public-detached.sqlite3"
    shutil.copy2(report_path, detached_public)
    restored_bytes = RunDB(detached_public).report("parent", "json", 0)
    assert restored_bytes == public_bytes
    restored = json.loads(restored_bytes)
    public_audit = restored["state"]["findings"][0]["collection"]["operator_post_audit"]
    assert public_audit == public
    assert public_audit["cross_review_id"] == expected_ids["cross"]
    assert public_audit["dispatches"]["cross"] == (
        detached_ledger.public_dispatch_ref(expected_ids["cross"], cross)
    )
    assert b"Bearer A" not in restored_bytes and b"Bearer B" not in restored_bytes


def test_expired_review_and_grant_fail_closed_without_dispatch(tmp_path):
    book = OperatorPostReviewBook(tmp_path / "post-review.sqlite3", run_id="parent")
    body = b'{"account_id":"B"}'
    source = _grant("source", "source", body, source_side_effect_free=True)
    expiry = datetime.fromisoformat(source.expires_at)
    book.add_source_bundle(
        source, None, approval_ref="short-review",
        reviewer_digest=REVIEWER_DIGEST, expires_at=expiry,
    )
    preview = SourcePostPreview(
        source.run_id, source.call_id, "POST", URL, source.body_sha256,
        source.request_sha256, "b", "snapshot-B", HEADERS, body,
    )
    assert book.review_source(preview) == (source,)
    with sqlite3.connect(tmp_path / "post-review.sqlite3") as db:
        db.execute(
            "UPDATE post_operator_reviews SET expires_at = ?",
            ((datetime.now(UTC) + timedelta(hours=12)).isoformat(),),
        )
    # Extending an approval in the copied DB invalidates its audit ID even
    # though the new timestamp is still in the future.
    assert book.review_source(preview) is None

    expired = replace(
        source, expires_at=(datetime.now(UTC) - timedelta(seconds=1)).isoformat(),
    )
    gate = BolaPostGate([URL], [expired])
    assert not gate.check(
        channel="tool", run_id="source-worker", call_id="source", method="POST",
        url=URL, headers=HEADERS, body=body, auth_context_id="b",
        auth_snapshot_id="snapshot-B", principal_id="B",
    )
    assert gate.receipts("source-worker", "source")[0] is None


def _send_through_gate(gate: BolaPostGate, grant: ExactPostGrant, body: bytes) -> None:
    args = dict(
        run_id=grant.run_id, call_id=grant.call_id, method="POST",
        url=grant.url, headers=_headers(grant.principal_id), body=body,
    )
    assert gate.check(
        channel="tool", **args, auth_context_id=grant.auth_context_id,
        auth_snapshot_id=grant.auth_snapshot_id, principal_id=grant.principal_id,
    )
    assert gate.check(channel="proxy", reserve_proxy=True, **args)
    gate.attest_proxy_dispatch(grant.run_id, grant.call_id, grant.request_sha256)


def test_completed_gate_dispatch_automatically_audits_and_fails_closed(tmp_path):
    book = OperatorPostReviewBook(tmp_path / "post-review.sqlite3", run_id="parent")
    body = b'{"account_id":"B"}'
    source = _grant("source", "source", body, source_side_effect_free=True)
    book.add_source_bundle(
        source, None, approval_ref="approved-source", reviewer_digest=REVIEWER_DIGEST,
        expires_at=datetime.fromisoformat(source.expires_at),
    )
    gate = BolaPostGate([URL], [source])
    gate.set_dispatch_auditor(
        lambda grant, _: book.record_gate_dispatch("source", grant, gate)
    )
    _send_through_gate(gate, source, body)
    assert gate.proxy_attested(source.run_id, source.call_id)
    with sqlite3.connect(tmp_path / "post-review.sqlite3") as db:
        assert db.execute("SELECT count(*) FROM post_gate_dispatches").fetchone()[0] == 1
    with pytest.raises(ValueError):
        gate.set_dispatch_auditor(lambda *_: True)

    denied = BolaPostGate([URL], [replace(source, call_id="denied")],
                          on_completed_dispatch=lambda *_: False)
    _send_through_gate(denied, replace(source, call_id="denied"), body)
    assert not denied.proxy_attested(source.run_id, "denied")
    assert denied.receipts(source.run_id, "denied")[1] is None


def test_review_cannot_retroactively_authorize_sent_or_prepared_post(tmp_path):
    db_path = tmp_path / "post-review.sqlite3"
    book = OperatorPostReviewBook(db_path, run_id="parent")
    body = b'{"account_id":"B"}'
    source = _grant("source", "source", body, source_side_effect_free=True)
    gate = BolaPostGate([URL], [source])
    _send_through_gate(gate, source, body)
    book.add_source_bundle(
        source, None, approval_ref="retroactive", reviewer_digest=REVIEWER_DIGEST,
        expires_at=datetime.fromisoformat(source.expires_at),
    )
    assert not book.record_gate_dispatch("source", source, gate)
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT count(*) FROM post_gate_dispatches").fetchone()[0] == 0

    second = _grant("second", "source", body, source_side_effect_free=True)
    gate2 = BolaPostGate([URL], [second])
    book.add_source_bundle(
        second, None, approval_ref="after-preparation", reviewer_digest=REVIEWER_DIGEST,
        expires_at=datetime.fromisoformat(second.expires_at),
    )
    _send_through_gate(gate2, second, body)
    assert not book.record_gate_dispatch("source", second, gate2)
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT count(*) FROM post_gate_dispatches").fetchone()[0] == 0


def test_one_dispatch_cannot_be_replayed_under_another_operator_review(tmp_path):
    db_path = tmp_path / "post-review.sqlite3"
    ledger = PostReviewLedger(db_path, "parent")
    body = b'{"account_id":"B"}'
    source = _grant("source", "source", body, source_side_effect_free=True)
    expiry = datetime.fromisoformat(source.expires_at)
    review_args = dict(
        stage="source", candidate_id="candidate", case_id="candidate",
        source_transaction_id="source", reviewer_digest=REVIEWER_DIGEST,
        expires_at=expiry, grants=(source,),
    )
    first = ledger.append_review(approval_ref="first-review", **review_args)
    second = ledger.append_review(approval_ref="second-review", **review_args)
    gate = BolaPostGate([URL], [source])
    _send_through_gate(gate, source, body)
    assert ledger.record_gate_dispatch(first, source, gate)
    assert not ledger.record_gate_dispatch(second, source, gate)
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT count(*) FROM post_gate_dispatches").fetchone()[0] == 1
