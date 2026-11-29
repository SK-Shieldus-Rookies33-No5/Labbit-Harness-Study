"""A reviewed API family can use the exact three-read gate without account-ID reuse."""

import json
import shutil
import sqlite3
from dataclasses import replace

import httpx
import pytest

from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import ToolLimits
from base_harness.report.exporter import render_report_json
from base_harness.run_db import SCHEMA, VERSION, RunDB
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.builtin.bola.operator_proof import OperatorProofRegistry
from base_harness.tools.builtin.bola.policy_review_ledger import PolicyReviewLedger
from base_harness.tools.builtin.common.http import http_tools
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    ObjectiveSpec,
    RunLifecycleStatus,
    ToolContext,
)
from tests.test_bola_family_receipts import _family_manifest, _pin_pair, _setup


def _armed(tmp_path, *, owner_status=200):
    traffic, auth, family, pinned, _ = _setup(tmp_path)
    ids = _pin_pair(family, pinned)
    owner_url, own_url = family.derive_pair("run", "candidate", ids["a"], ids["b"])
    claim = family.claim_pair(
        "run", "candidate", "case", ids["a"], ids["b"],
        ((owner_url, "GET", 2, "grant-owner"), (own_url, "GET", 1, "grant-own")),
    )
    traffic.bind_worker("case-worker", "run", "case")

    class NoAccountReceipts:
        def validate_claim(self, _claim):
            return False

        def claim_for(self, _worker):
            return None

    gate = BolaReadGate(traffic, auth, NoAccountReceipts(), family_receipts=family)
    gate.arm("case-worker", claim)
    sent = []

    def respond(request):
        sent.append((request.headers["Authorization"], str(request.url)))
        status = owner_status if len(sent) == 1 else 200
        if len(sent) == 3:
            status = 404
        return httpx.Response(
            status,
            headers={"Cache-Control": "no-store"},
            json={"id": request.url.path.rsplit("/", 1)[-1]},
        )

    request = http_tools(
        traffic, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(respond), bola_read_gate=gate,
    )[0]
    return traffic, auth, family, gate, claim, request, sent


def _send(request, call_id, url, context_id):
    return request.handler(
        {"url": url, "auth_context_id": context_id},
        ToolContext("case-worker", call_id),
    )


def test_family_gate_sends_only_claimed_owner_own_cross_and_verifier_reviews(tmp_path):
    traffic, auth, _family, gate, claim, request, sent = _armed(tmp_path)
    assert _send(request, "wrong", claim.requester_url, claim.requester_context_id).is_error
    assert sent == []
    assert not _send(request, "owner", claim.owner_url, claim.owner_context_id).is_error
    assert not _send(request, "own", claim.requester_url, claim.requester_context_id).is_error
    _send(request, "cross", claim.owner_url, claim.requester_context_id)
    assert gate.dispatched_ids("case-worker") == ("owner", "own", "cross")
    assert sent == [
        ("Bearer a", claim.owner_url),
        ("Bearer b", claim.requester_url),
        ("Bearer b", claim.owner_url),
    ]
    verifier = bola_case_tools(traffic, auth, read_gate=gate)[0]
    args = {
        "operation": "read", "case_id": "candidate",
        "transaction_ids": ["owner", "own", "cross"],
        "owner_context_id": claim.owner_context_id,
        "requester_context_id": claim.requester_context_id,
        "owner_receipt_id": claim.owner_receipt_id,
        "requester_receipt_id": claim.requester_receipt_id,
        "location": "path", "path_index": 2,
        "object_pointer": "/id",
    }
    context = ToolContext("case-worker", "verify", frozenset(args["transaction_ids"]))
    finding = verifier.handler(args, context).findings[0]
    assert finding.verdict.value == "REVIEW"
    assert finding.collection["family_read_claim"]["family"] == "documents"
    assert finding.collection["family_read_claim"]["candidate_id"] == "candidate"
    assert finding.collection["family_read_claim"]["evidence_transaction_ids"] == [
        "owner", "own", "cross",
    ]
    for changed in (
        {"case_id": "another"},
        {"object_pointer": "/other"},
        {"path_index": 1},
    ):
        mismatch = verifier.handler({**args, **changed}, context).findings[0]
        assert mismatch.reason_code == "BOLA_READ_BINDING_MISMATCH"


def test_family_gate_owner_baseline_failure_blocks_other_reads(tmp_path):
    _traffic, _auth, _family, gate, claim, request, sent = _armed(
        tmp_path, owner_status=403,
    )
    _send(request, "owner", claim.owner_url, claim.owner_context_id)
    assert gate.dispatched_ids("case-worker") == ("owner",)
    assert _send(request, "own", claim.requester_url, claim.requester_context_id).is_error
    assert _send(request, "cross", claim.owner_url, claim.requester_context_id).is_error
    assert sent == [("Bearer a", claim.owner_url)]


def test_family_gate_refuses_other_family_or_grant_before_transmission(tmp_path):
    traffic, auth, family, _gate, claim, _request, _sent = _armed(tmp_path)
    for changed in (
        {"family": "accounts"},
        {"route_template": claim.route_template.replace("documents", "accounts")},
        {"owner_object_id": claim.requester_object_id},
        {"approved_grants": (
            (claim.owner_url, "GET", 3, "grant-owner"),
            (claim.requester_url, "GET", 1, "grant-own"),
        )},
    ):
        forged = replace(claim, **changed)
        gate = BolaReadGate(traffic, auth, object(), family_receipts=family)
        with pytest.raises(ValueError, match="complete claimed"):
            gate.arm("case-worker", forged)


def test_family_policy_review_is_durable_and_stays_review(tmp_path):
    traffic, auth, family, gate, claim, request, _sent = _armed(tmp_path)
    for call_id, url, context_id in (
        ("owner", claim.owner_url, claim.owner_context_id),
        ("own", claim.requester_url, claim.requester_context_id),
        ("cross", claim.owner_url, claim.requester_context_id),
    ):
        _send(request, call_id, url, context_id)
    manifest = _family_manifest(family, {
        "a": claim.owner_receipt_id, "b": claim.requester_receipt_id,
    })
    registry = OperatorProofRegistry(manifest, reviewer=lambda _digest: True)
    ledger = PolicyReviewLedger(tmp_path / "policy.sqlite3", "run")

    def reviewer(selected, ids):
        proof = registry.attest_family_claim(selected, auth, family)
        if proof is None:
            return None
        return proof, ledger.record(selected, proof, proof.review_ref, ids)

    args = {
        "operation": "read", "case_id": "candidate",
        "transaction_ids": ["owner", "own", "cross"],
        "owner_context_id": claim.owner_context_id,
        "requester_context_id": claim.requester_context_id,
        "owner_receipt_id": claim.owner_receipt_id,
        "requester_receipt_id": claim.requester_receipt_id,
        "location": "path", "path_index": 2, "object_pointer": "/id",
    }
    context = ToolContext("case-worker", "verify", frozenset(args["transaction_ids"]))
    verifier = bola_case_tools(
        traffic, auth, read_gate=gate, operator_read_proof_reviewer=reviewer,
    )[0]
    finding = verifier.handler(args, context).findings[0]
    assert finding.verdict.value == "REVIEW"
    policy = finding.collection["operator_policy_review"]
    assert policy["family"] == "documents"
    assert policy["route_template"] == claim.route_template
    assert policy["evidence_transaction_ids"] == ["owner", "own", "cross"]
    assert len(policy["audit_sha256"]) == 64
    assert ledger.path.stat().st_mode & 0o077 == 0
    detached_policy = tmp_path / "detached-policy.sqlite3"
    shutil.copy2(ledger.path, detached_policy)
    with sqlite3.connect(detached_policy) as db:
        private_row = db.execute(
            "SELECT run_id, candidate_id, manifest_sha256, evidence_ids_sha256 "
            "FROM policy_reviews WHERE audit_id = ?", (policy["audit_sha256"],),
        ).fetchone()
    assert private_row[:3] == (
        "run", "candidate", registry.attest_family_claim(claim, auth, family).manifest_sha256,
    )
    assert len(private_row[3]) == 64
    public_bytes = render_report_json(EngineRunResult(
        "run", ObjectiveSpec("Check BOLA family GET"),
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED,
        ExplorationState("run", findings=(finding,)),
    )).encode()
    writer = tmp_path / "writer.sqlite3"
    with sqlite3.connect(writer) as db:
        db.executescript(SCHEMA)
        db.execute("INSERT INTO archive(singleton,run,version,head) VALUES(1,?,?,0)",
                   ("run", VERSION))
        db.execute("INSERT INTO public_reports VALUES(?,?,?,?)", (
            0, json.dumps({"run_id": "run", "revision": 0}), public_bytes,
            b"# BOLA family GET\n",
        ))
    detached_public = tmp_path / "detached-public.sqlite3"
    shutil.copy2(writer, detached_public)
    restored = RunDB(detached_public).report("run", "json", 0)
    assert restored == public_bytes
    public_policy = json.loads(restored)["state"]["findings"][0]["collection"][
        "operator_policy_review"
    ]
    assert public_policy["audit_sha256"] == policy["audit_sha256"]
    assert public_policy["family"] == "documents"
    assert b"Bearer a" not in restored and b"Bearer b" not in restored
    manifest["accounts"][1]["delegated_object_ids"] = [claim.owner_object_id]
    untrusted = OperatorProofRegistry(manifest, reviewer=lambda _digest: True)
    assert untrusted.attest_family_claim(claim, auth, family) is None
