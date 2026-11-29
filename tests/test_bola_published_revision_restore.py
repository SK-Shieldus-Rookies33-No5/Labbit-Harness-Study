"""A published BOLA report survives a detached, closed run database copy."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from base_harness.app import _write_engine_reports
from base_harness.run_db import NAME, RunDB
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    RunLifecycleStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)


def test_actual_publisher_bola_revision_survives_detached_sqlite(tmp_path: Path) -> None:
    run_id = "run-bola-published"
    original_dir = tmp_path / "original" / run_id
    original_dir.mkdir(parents=True)
    db_path = original_dir / NAME
    transaction_id = "cross-account-1"
    account_url = "https://bank.example.test/api/accounts/A1"
    private_token = "private-bearer-token-not-for-report"
    response_body = '{"accountId":"A1","nickname":"owner only"}'
    response_digest = hashlib.sha256(response_body.encode()).hexdigest()
    record = {
        "transaction_id": transaction_id,
        "request": {
            "method": "GET",
            "url": account_url,
            "headers": [{"name": "Authorization", "value": f"Bearer {private_token}"}],
        },
        "response": {
            "status": 200,
            "reason": "OK",
            "headers": [],
            "body": {
                "state": "captured",
                "text": response_body,
                "bytes": len(response_body.encode()),
                "truncated": False,
            },
        },
    }
    with TrafficStore(db_path) as traffic:
        traffic.append(
            run_id=run_id,
            intent_id="bola-case",
            worker_run_id="case-worker",
            record=record,
        )

    finding = Finding(
        check="bola_idor",
        verdict=Verdict.REVIEW,
        title="Cross-account read needs independent authentication evidence",
        target=account_url,
        rationale="Owner and requester baselines were captured; sender proof is incomplete.",
        reason_code="AUTHENTICATION_UNVERIFIED",
        missing_evidence=("independent sender principal proof",),
        collection={
            "transaction_ids": [transaction_id],
            "response_sha256": response_digest,
        },
    )
    snapshot = EvidenceSnapshot(
        snapshot_id="bola-snapshot-1",
        run_id=run_id,
        intent_id="bola-case",
        worker_run_id="case-worker",
        call_id=transaction_id,
        transaction_id=transaction_id,
        finding_check="bola_idor",
        finding_target=account_url,
        field="/response/status",
        quote="200",
        masked_transaction={
            "transaction_id": transaction_id,
            "request": {"method": "GET", "url": account_url, "headers": []},
            "response": {"status": 200, "body_sha256": response_digest},
        },
    )
    vulnerability = VulnerabilityRecord(
        vulnerability_id="bola-review-1",
        run_id=run_id,
        intent_id="bola-case",
        worker_run_id="case-worker",
        finding=finding,
        status=VulnerabilityStatus.REVIEW,
        snapshot_ids=(snapshot.snapshot_id,),
    )
    result = EngineRunResult(
        run_id,
        ObjectiveSpec("Offline BOLA evidence publication"),
        RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED,
        ExplorationState(run_id, findings=(finding,)),
        vulnerabilities=(vulnerability,),
        evidence_snapshots=(snapshot,),
    )

    # Exercise the app's real revision-zero publisher, rather than inserting a
    # public_reports row or reconstructing report bytes from the copied DB.
    _write_engine_reports(result, original_dir)
    original = RunDB(db_path)
    expected_json = original.report(run_id, "json", 0)
    expected_markdown = original.report(run_id, "markdown", 0)
    expected_public_hash = hashlib.sha256(expected_json).hexdigest()
    public = json.loads(expected_json)
    assert public["vulnerabilities"][0]["vulnerability_id"] == "bola-review-1"
    assert public["vulnerabilities"][0]["snapshot_ids"] == [snapshot.snapshot_id]
    assert public["evidence_snapshots"][0]["transaction_id"] == transaction_id
    assert public["evidence_snapshots"][0]["masked_transaction"]["response"][
        "body_sha256"
    ] == response_digest
    assert private_token.encode() not in expected_json + expected_markdown

    detached_dir = tmp_path / "detached"
    detached_dir.mkdir()
    detached_db = detached_dir / NAME
    original.backup(detached_db)
    with sqlite3.connect(detached_db) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert db.execute("SELECT head FROM archive").fetchone() == (0,)
        saved = db.execute(
            "SELECT json,markdown FROM public_reports WHERE revision=0"
        ).fetchone()
        assert saved == (expected_json, expected_markdown)
    restored = RunDB(detached_db)
    assert restored.report(run_id, "json", 0) == expected_json
    assert restored.report(run_id, "markdown", 0) == expected_markdown
    assert hashlib.sha256(restored.report(run_id, "json", 0)).hexdigest() == (
        expected_public_hash
    )
    with TrafficStore(detached_db, read_only=True) as traffic:
        stored = traffic.get(run_id=run_id, transaction_id=transaction_id)
        assert stored is not None
        assert stored.record["request"]["url"] == account_url
        assert stored.record["response"]["status"] == 200
        assert hashlib.sha256(
            stored.record["response"]["body"]["text"].encode()
        ).hexdigest() == response_digest
