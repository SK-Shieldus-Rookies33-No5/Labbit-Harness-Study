"""A private observed-POST case must bind source, grants, wire receipts and final state."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from base_harness import worker_profiles
from base_harness.app import Harness, _LoopIntentWorker, _summarize_worker
from base_harness.bola_coverage import candidate_attempted, observed_post_candidate_id
from base_harness.bola_post_gate import BolaPostGate, ExactPostGrant, prepared_request_digest
from base_harness.config import Approval, HarnessConfig, PolicyConfig, ToolLimits
from base_harness.engine import ExplorationEngine
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.safety import PatternOutputGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.builtin.bola.observed_post import (
    ObservedPostCase,
    ObservedPostRegistry,
    ServerAuditProof,
    _digest,
    _preflight,
    _prove_cross_wire_differential,
    _saved_call,
    bola_observed_post_case_tool,
)
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    BolaApiCandidate,
    FinishReason,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    PlannerFinalization,
    RunConstraints,
    RunResult,
    StopReason,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
)

URL = "https://site.test/update"
OWNER = "https://site.test/objects/A"
OWN = "https://site.test/objects/B"


def test_ordinary_harness_exposes_review_when_post_proof_is_unavailable():
    harness = Harness(HarnessConfig(), model=ScriptedClient([]))
    tools = default_tools(
        TransactionStore(), ToolLimits(), auth_store=AuthContextStore(),
        observed_post_registry=harness._observed_post_registry,
        observed_post_guard=DefaultPolicyGuard(PolicyConfig(allowed_hosts=("site.test",))),
        bola_post_gate=harness._bola_post_gate,
    )
    tool = next((item for item in tools if item.name == "bola_observed_post_case"), None)
    assert tool is not None
    result = json.loads(tool.handler(
        {"case_id": "observed-candidate"}, ToolContext("run", "case")
    ).content)
    assert result["status"] == "REVIEW"
    assert result["reason"] == "source_provenance_unavailable"
    assert "preauthorized source POST and proxy/auth receipts" in result["missing_evidence"]
    harness._bola_post_gate.guard_url(URL)
    assert not harness._bola_post_gate.check(
        channel="tool", run_id="run", call_id="cross", method="POST", url=URL,
        headers=(), body=b'{}',
    )


class _ProxyReceiptSink:
    def __init__(self):
        self.records = {}

    def get(self, *, run_id, worker_run_id, transaction_id):
        return self.records.get((run_id, worker_run_id, transaction_id))

    def append(self, *, run_id, worker_run_id, record, **_):
        self.records[(run_id, worker_run_id, record["transaction_id"])] = SimpleNamespace(
            source="proxy", method=record["request"]["method"],
            url=record["request"]["url"],
            record={"execution": {
                "proxy_request_sha256": record["execution"]["prepared_request_sha256"],
                "upstream_dispatched": True,
            }},
        )


def _prepared(auth, context_id, method, url, body="", headers=None):
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
        request = client.build_request(
            method, url, headers=auth.inject(context_id, url, headers or {}),
            content=body if method == "POST" else None,
        )
    return request


def _grant(
    auth, context_id, call_id, purpose, body, url, candidate_id, source_hash="", *,
    run_id="run",
):
    request = _prepared(auth, context_id, "POST", url, body, {"Content-Type": "application/json"})
    return ExactPostGrant(
        run_id=run_id, call_id=call_id, purpose=purpose, method="POST", url=url,
        body_sha256=hashlib.sha256(body.encode()).hexdigest(),
        request_sha256=prepared_request_digest(
            "POST", url, request.headers.multi_items(), request.content,
        ),
        principal_id="A" if context_id == "a" else "B", auth_context_id=context_id,
        auth_snapshot_id=auth.snapshot_id(context_id, url),
        source_transaction_id="source" if purpose != "source" else "",
        source_sha256=source_hash, candidate_id=candidate_id, selector="/account_id",
        source_side_effect_free=purpose == "source",
    )


def _saved(store, auth, tx_id, context_id, method, url, response, body="", *, run_id="run"):
    request = _prepared(
        auth, context_id, method, url, body,
        {"Content-Type": "application/json"} if method == "POST" else {},
    )
    record = {
        "run_id": run_id, "transaction_id": tx_id,
        "request": {
            "method": method, "url": url, "auth_context_id": context_id,
            "headers": [{"name": k, "value": v} for k, v in request.headers.multi_items()],
            "body": {"state": "captured" if method == "POST" else "not_applicable",
                     "text": body, "truncated": False},
        },
        "response": {
            "status": 200, "headers": [{"name": "Cache-Control", "value": "no-store"}],
            "body": {"state": "captured", "text": json.dumps(response), "truncated": False},
        },
        "execution": {
            "sent_at": datetime.now(UTC).isoformat(), "error": None,
            "timeout": False, "redirects": [],
            "auth_snapshot_id": auth.snapshot_id(context_id, url),
            "prepared_request_sha256": prepared_request_digest(
                method, url, request.headers.multi_items(), request.content,
            ),
        },
    }
    store.add(run_id, record, raw_request_body=body.encode() if method == "POST" else None)
    return record


def test_cross_wire_proof_preserves_application_headers_and_rejects_extra_changes():
    auth = AuthContextStore()
    auth.register(
        "b", origin="https://site.test", headers={"Authorization": "Bearer B"},
        principal_id="B", owned_object_ids=frozenset({"B"}),
        delegated_object_ids=frozenset(),
    )
    source_body = '{"account_id":"B","value":"unique-case-value"}'
    headers = {
        "Content-Type": "application/json", "Accept": "application/problem+json",
        "User-Agent": "client/7", "Accept-Encoding": "identity", "X-Flow": "reviewed",
    }
    request = _prepared(auth, "b", "POST", URL, source_body, headers)
    source = {"request": {
        "method": "POST", "url": URL, "auth_context_id": "b",
        "headers": [
            {"name": name, "value": value} for name, value in request.headers.multi_items()
        ],
        "body": {"text": source_body},
    }}
    cross = {
        "method": "POST", "url": URL, "auth_context_id": "b", "headers": headers,
        "body": source_body.replace('"B"', '"A"', 1),
    }
    mutation = {"location": "json", "selector": {"pointer": "/account_id"}}
    _prove_cross_wire_differential(source, source_body.encode(), cross, mutation, "B", "A", auth)
    assert {
        name.lower(): value
        for name, value in _saved_call(source, "b", source_body.encode())["headers"].items()
    } == {name.lower(): value for name, value in headers.items()}

    for changed in (
        {**cross, "headers": {**headers, "X-Flow": "other"}},
        {**cross, "headers": {key: value for key, value in headers.items() if key != "X-Flow"}},
        {**cross, "body": cross["body"].replace("unique-case-value", "other")},
        {**cross, "url": URL + "?side_effect=1"},
        {**cross, "method": "PUT"},
    ):
        with pytest.raises(ValueError):
            _prove_cross_wire_differential(
                source, source_body.encode(), changed, mutation, "B", "A", auth,
            )


@pytest.mark.parametrize(
    "cross_status,approve_cross,handoff,capsule_error,audit_mode",
    [
        (403, True, False, "", ""), (200, True, False, "", ""),
        (200, False, False, "", ""), (403, True, True, "", ""),
        (403, True, True, "wrong_intent", ""),
        (403, True, True, "expired", ""),
        (403, True, True, "source_mismatch", ""),
        (403, True, True, "missing_owner_evidence", ""),
        (403, True, True, "missing_restore_evidence", ""),
        (403, True, True, "missing_restore_grant", ""),
        (403, True, False, "wrong_cross_principal", ""),
        (403, True, False, "wrong_owner_restore_principal", ""),
        (403, True, False, "swapped_grant_principals", ""),
        (200, True, False, "", "signed"),
        (200, True, False, "", "invalid_signature"),
        (403, True, False, "", "identity_swap"),
        (200, True, False, "", "identity_missing"),
    ],
)
def test_observed_post_verifies_only_after_exact_execution(
    cross_status, approve_cross, handoff, capsule_error, audit_mode
):
    auth = AuthContextStore()
    auth.register(
        "a", origin="https://site.test", headers={"Authorization": "Bearer A"},
        principal_id="A", owned_object_ids=frozenset({"A"}),
        delegated_object_ids=frozenset(),
    )
    auth.register(
        "b", origin="https://site.test", headers={"Authorization": "Bearer B"},
        principal_id="B", owned_object_ids=frozenset({"B"}),
        delegated_object_ids=frozenset(),
    )
    sink = _ProxyReceiptSink()
    store = TransactionStore(durable_sink=sink)
    source_run = "source-worker" if handoff else "run"
    verifier_run = "verifier-worker" if handoff else "run"
    if handoff:
        store.bind_worker(source_run, "parent", "source-intent")
    state_a = {"id": "A", "value": "old", "version": 1, "audit": []}
    expected_final = (
        {"id": "A", "value": "old", "version": 3, "audit": ["cross", "restore"]}
        if cross_status == 200 else state_a
    )
    state_b = {"id": "B", "value": "old", "version": 1, "audit": []}
    source_body = '{"account_id":"B","value":"unique-case-value"}'
    cross_body = source_body.replace('"B"', '"A"', 1)
    restore_body = '{"account_id":"A","value":"old"}'
    if not handoff:
        _saved(store, auth, "a-me", "a", "GET", "https://site.test/me", {"principal": "A"})
        _saved(store, auth, "b-me", "b", "GET", "https://site.test/me", {"principal": "B"})
        _saved(store, auth, "a-get", "a", "GET", OWNER, state_a)
        _saved(store, auth, "b-get", "b", "GET", OWN, state_b)
    _saved(store, auth, "b-pre", "b", "GET", OWN, state_b, run_id=source_run)
    source = _saved(
        store, auth, "source", "b", "POST", URL, {"ok": True}, source_body,
        run_id=source_run,
    )
    _saved(store, auth, "b-post", "b", "GET", OWN, state_b, run_id=source_run)
    _saved(store, auth, "b-final", "b", "GET", OWN, state_b, run_id=source_run)
    source_hash = _digest(source)
    candidate_id = observed_post_candidate_id(
        URL, "source", source["execution"]["prepared_request_sha256"],
        "json", json.dumps({"pointer": "/account_id"}, sort_keys=True), "B",
    )
    gate = BolaPostGate([URL], [
        _grant(
            auth, "b", "source", "source", source_body, URL, candidate_id,
            run_id=source_run,
        ),
    ])
    request = _prepared(auth, "b", "POST", URL, source_body, {"Content-Type": "application/json"})
    assert gate.check(
        channel="tool", run_id=source_run, call_id="source", method="POST", url=URL,
        headers=request.headers.multi_items(), body=request.content, auth_context_id="b",
        auth_snapshot_id=auth.snapshot_id("b", URL), principal_id="B",
    )
    assert gate.check(
        channel="proxy", run_id=source_run, call_id="source", method="POST", url=URL,
        headers=request.headers.multi_items(), body=request.content,
    )
    if handoff:
        store.pin_observed_post(
            source_run, "source",
            source_sha256=source_hash, b_pre_id="b-pre", b_post_id="b-post",
            b_final_id="b-final", auth=auth, gate=gate,
            b_context_id="b", b_object_id="B", b_object_url=OWN,
            b_object_pointer="/id",
        )
        store.discard(source_run)
        if capsule_error == "expired":
            store._pinned_observed_posts["parent"] = replace(
                store._pinned_observed_posts["parent"],
                expires_at=datetime.now(UTC) - timedelta(seconds=1),
            )
        store.bind_worker(
            verifier_run, "parent",
            "other-intent" if capsule_error == "wrong_intent" else "verify-intent",
        )
        if capsule_error not in {"wrong_intent", "expired"}:
            assert store.designate_pinned_observed_post(verifier_run, candidate_id)
        assert store.get(source_run, "source") is None
        assert store.raw_request_body(source_run, "source") is None
        if capsule_error not in {"wrong_intent", "expired"}:
            assert store.pinned_observed_post(verifier_run).raw_body == source_body.encode()
            store.bind_worker("second-verifier", "parent", "verify-intent")
            assert store.pinned_observed_post("second-verifier") is None
        _saved(
            store, auth, "a-me", "a", "GET", "https://site.test/me",
            {"principal": "A"}, run_id=verifier_run,
        )
        _saved(
            store, auth, "b-me", "b", "GET", "https://site.test/me",
            {"principal": "B"}, run_id=verifier_run,
        )
        _saved(store, auth, "a-get", "a", "GET", OWNER, state_a, run_id=verifier_run)
        _saved(store, auth, "b-get", "b", "GET", OWN, state_b, run_id=verifier_run)
    restore_source = _saved(
        store, auth, "restore-source", "a", "POST", URL, {"ok": True}, restore_body,
        run_id=verifier_run,
    )
    case = ObservedPostCase(
        case_id=candidate_id, run_id=verifier_run, source_transaction_id="source",
        source_sha256=("0" * 64 if capsule_error == "source_mismatch" else source_hash),
        owner_read_transaction_id="a-get",
        requester_read_transaction_id="b-get",
        owner_restore_transaction_id="restore-source",
        owner_restore_sha256=_digest(restore_source),
        owner_identity_transaction_id="a-me", requester_identity_transaction_id="b-me",
        owner_principal_id="A", requester_principal_id="B", identity_pointer="/principal",
        owner_context_id="a", requester_context_id="b",
        owner_object_id="A", requester_object_id="B", object_pointer="/id",
        version_pointer="/version", audit_pointer="/audit",
        mutation={"location": "json", "pointer": "/account_id"},
        cross_call_id="cross", restore_call_id="restore", policy_evidence_ref="policy-reviewed",
        policy_complete=True,
        isolated_object=audit_mode not in {"signed", "invalid_signature"},
        unique_test_value="unique-case-value",
        expected_final_sha256=_digest(expected_final), source_b_pre_id="b-pre",
        source_b_post_id="b-post", source_b_final_id="b-final",
        source_may_change=False, requester_object_url=OWN,
        source_worker_run_id=source_run if handoff else "",
    )
    reviewed = []

    def approve(preview):
        reviewed.append(preview)
        assert preview.owner_state == state_a
        assert preview.requester_state == state_b
        assert preview.cross_args["body"] == cross_body
        assert preview.restore_args["body"] == restore_body
        if not approve_cross:
            return None
        if capsule_error == "missing_restore_grant":
            return (_grant(
                auth, "b", "cross", "cross", cross_body, URL, candidate_id,
                source_hash, run_id=verifier_run,
            ),)
        cross_grant = _grant(
                auth, "b", "cross", "cross", cross_body, URL, candidate_id,
                source_hash, run_id=verifier_run,
            )
        restore_grant = _grant(
                auth, "a", "restore", "owner_restore", restore_body, URL,
                candidate_id, source_hash, run_id=verifier_run,
            )
        if capsule_error in {"wrong_cross_principal", "swapped_grant_principals"}:
            cross_grant = replace(cross_grant, principal_id="A")
        if capsule_error in {"wrong_owner_restore_principal", "swapped_grant_principals"}:
            restore_grant = replace(restore_grant, principal_id="B")
        return cross_grant, restore_grant

    case_reviews = []

    def review_case(review):
        case_reviews.append(review)
        assert review.selected_candidate_id == candidate_id
        assert review.worker_run_id == verifier_run
        return case

    audit_key = Ed25519PrivateKey.generate() if audit_mode in {
        "signed", "invalid_signature"
    } else None

    def audit_proof(preview):
        event = {
            "case_id": preview.case.case_id, "run_id": preview.case.run_id,
            "cross_call_id": preview.case.cross_call_id,
            "prepared_request_sha256": preview.cross_record["execution"][
                "prepared_request_sha256"
            ],
            "owner_object_id": preview.case.owner_object_id,
            "requester_principal_id": preview.case.requester_principal_id,
            "after_state_sha256": _digest(preview.after_state),
            "sent_at": preview.sent_at, "decision": "changed",
        }
        material = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
        return ServerAuditProof(
            event, audit_key.sign(material if audit_mode == "signed" else b"other-call")
        )

    registry = ObservedPostRegistry(
        () if handoff else (case,), grant_reviewer=approve,
        case_reviewer=review_case if handoff else None,
        trusted_audit_public_key=(audit_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ) if audit_key else None),
        server_audit_reviewer=audit_proof if audit_key else None,
    )
    if handoff and capsule_error not in {"wrong_intent", "expired"}:
        registry.bind_selected_candidate(verifier_run, candidate_id)
    policy = PolicyConfig(
        allowed_hosts=("site.test",),
        approvals=(Approval("post", "http_send", "POST", URL, max_calls=2),),
    )
    guard = DefaultPolicyGuard(policy)

    def respond(request):
        if request.url.path == "/me":
            principal = "A" if request.headers["Authorization"] == "Bearer A" else "B"
            if audit_mode == "identity_missing" and principal == "B":
                return httpx.Response(503, json={"error": "unavailable"})
            if audit_mode == "identity_swap":
                principal = "B" if principal == "A" else "A"
            return httpx.Response(
                200, json={"principal": principal}, headers={"Cache-Control": "no-store"}
            )
        if request.method == "POST":
            restoring = b'"value":"old"' in request.content
            call_id = "restore" if restoring else "cross"
            assert gate.check(
                channel="proxy", run_id=verifier_run, call_id=call_id, method="POST", url=URL,
                headers=request.headers.multi_items(), body=request.content,
            )
            if restoring:
                state_a.update(value="old", version=3, audit=["cross", "restore"])
                return httpx.Response(200, json={"ok": True}, headers={"Cache-Control": "no-store"})
            if cross_status == 200:
                state_a.update(value="unique-case-value", version=2, audit=["cross"])
                return httpx.Response(200, json={"ok": True}, headers={"Cache-Control": "no-store"})
            return httpx.Response(403, json={"denied": True}, headers={"Cache-Control": "no-store"})
        if request.url.path == "/objects/A":
            return httpx.Response(200, json=state_a, headers={"Cache-Control": "no-store"})
        return httpx.Response(200, json=state_b, headers={"Cache-Control": "no-store"})

    tool = bola_observed_post_case_tool(
        registry, store, auth, ToolLimits(), guard, gate,
        transport=httpx.MockTransport(respond),
    )
    evidence = frozenset(store.ids(verifier_run))
    if capsule_error == "missing_owner_evidence":
        evidence -= {"a-get"}
    if capsule_error == "missing_restore_evidence":
        evidence -= {"restore-source"}
    output = tool.handler(
        {"case_id": candidate_id}, ToolContext(verifier_run, "case", evidence)
    )
    if capsule_error:
        assert json.loads(output.content)["status"] == "REVIEW"
        assert len(reviewed) == (1 if capsule_error in {
            "missing_restore_grant", "wrong_cross_principal",
            "wrong_owner_restore_principal", "swapped_grant_principals",
        } else 0)
        assert store.get(verifier_run, "cross") is None
        return
    if not approve_cross:
        blocked_payload = json.loads(output.content)
        assert blocked_payload["status"] == "REVIEW"
        assert blocked_payload["reason"] == "cross_approval_missing"
        assert len(reviewed) == 1
        assert gate.grant_for(verifier_run, "cross") is None
        assert store.get(verifier_run, "cross") is None
        blocked_summary = _summarize_worker(
            intent=IntentTask("verify-intent", "verify", URL, "", (), 3, 2),
            worker_run_id=verifier_run, round_index=2,
            result=RunResult(
                verifier_run, "verify", StopReason.COMPLETED, "",
                output.findings, 1, 1, "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z",
            ),
            records=[
                {"event": "tool_call", "data": {
                    "name": "bola_observed_post_case", "call_id": "case",
                    "arguments": {"case_id": candidate_id},
                }},
                {"event": "tool_result", "data": {
                    "name": "bola_observed_post_case", "call_id": "case", "status": "ok",
                    "synthetic": False, "truncated": False, "content": output.content,
                }},
            ],
            masked_transactions=store.records(verifier_run),
        )
        assert blocked_summary.bola_post_verifications == ()
        return
    expected_verdict = (
        Verdict.REVIEW if audit_mode in {
            "invalid_signature", "identity_swap", "identity_missing"
        } else
        Verdict.FAIL if cross_status == 200 else Verdict.PASS
    )
    assert json.loads(output.content)["status"] == expected_verdict.value
    if handoff:
        assert len(case_reviews) == 1
        assert registry.cases[candidate_id] is case
    assert len(reviewed) == 1
    assert output.findings[0].verdict is expected_verdict
    ids = json.loads(output.content)["transaction_ids"]
    assert len(ids) == (8 if cross_status == 200 else 7)
    events = [
        {"event": "tool_call", "data": {
            "name": "bola_observed_post_case", "call_id": "case",
            "arguments": {"case_id": candidate_id},
        }},
        {"event": "tool_result", "data": {
            "name": "bola_observed_post_case", "call_id": "case", "status": "ok",
            "synthetic": False, "truncated": False, "content": output.content,
        }},
        {"event": "finding", "data": {
            "call_id": "case", "finding": {
                "check": "bola", "verdict": expected_verdict.value,
            },
        }},
    ]
    candidate = BolaApiCandidate(
        candidate_id, "POST", URL, "observed_post", "source-intent", source_run,
        "source", "source", location="json",
        selector_json=json.dumps({"pointer": "/account_id"}, sort_keys=True),
        original_id="B",
        source_request_sha256=source["execution"]["prepared_request_sha256"],
    )

    def summary_for(case_events):
        return _summarize_worker(
            intent=IntentTask("verify-intent", "verify", URL, "", (), 3, 2),
            worker_run_id=verifier_run, round_index=2,
            result=RunResult(
                verifier_run, "verify", StopReason.COMPLETED, "",
                output.findings, 1, 1, "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z",
            ),
            records=case_events, masked_transactions=store.records(verifier_run),
        )

    summary = summary_for(events)
    assert len(summary.bola_post_verifications) == 1
    assert candidate_attempted(candidate, summary)
    blocked = json.loads(output.content)
    blocked["status"] = "REVIEW"
    blocked["transaction_ids"] = ids[:2]
    events[1]["data"]["content"] = json.dumps(blocked)
    events[2]["data"]["finding"]["verdict"] = "REVIEW"
    assert not candidate_attempted(candidate, summary_for(events))
    verifier = bola_case_tools(
        store, auth, observed_post_registry=registry, observed_post_gate=gate
    )[0]
    verified = verifier.handler(
        {"operation": "observed_post", "case_id": candidate_id,
         "source_transaction_id": "source", "transaction_ids": ids},
        ToolContext(verifier_run, "verify", frozenset((*evidence, *ids))),
    )
    assert verified.findings[0].verdict is expected_verdict
    incomplete = verifier.handler(
        {"operation": "observed_post", "case_id": candidate_id,
         "source_transaction_id": "source", "transaction_ids": ids[:-1]},
        ToolContext(verifier_run, "verify-missing-identity", frozenset((*evidence, *ids))),
    )
    assert incomplete.findings[0].verdict is Verdict.REVIEW
    store.get(verifier_run, "cross")["request"]["body"]["text"] = '{"account_id":"B"}'
    forged = verifier.handler(
        {"operation": "observed_post", "case_id": candidate_id,
         "source_transaction_id": "source", "transaction_ids": ids},
        ToolContext(verifier_run, "verify-forged", frozenset((*evidence, *ids))),
    )
    assert forged.findings[0].verdict is Verdict.REVIEW
    if handoff:
        store.discard(verifier_run)
        assert "parent" not in store._pinned_observed_posts


@pytest.mark.parametrize("mode", [
    "missing_case", "missing_owner", "missing_restore", "untrusted_audit", "restored",
])
def test_planner_selected_post_capsule_reaches_worker_and_missing_case_stays_review(
    tmp_path, mode
):
    """Exercise real intent dispatch and teardown with local mock evidence only."""
    auth = AuthContextStore()
    auth.register(
        "b", origin="https://site.test", headers={"Authorization": "Bearer B"},
        principal_id="B", owned_object_ids=frozenset({"B"}),
        delegated_object_ids=frozenset(),
    )
    auth.register(
        "a", origin="https://site.test", headers={"Authorization": "Bearer A"},
        principal_id="A", owned_object_ids=frozenset({"A"}),
        delegated_object_ids=frozenset(),
    )
    store = TransactionStore(durable_sink=_ProxyReceiptSink())
    gate = BolaPostGate([URL])
    source_body = '{"account_id":"B","value":"unique-case-value"}'
    cross_body = source_body.replace('"B"', '"A"', 1)
    restore_body = '{"account_id":"A","value":"old"}'
    state_b = {"id": "B", "value": "old", "version": 1, "audit": []}
    state_a = {"id": "A", "value": "old", "version": 1, "audit": []}
    final_a = {"id": "A", "value": "old", "version": 3, "audit": ["cross", "restore"]}
    observed: list[tuple[str, str, str]] = []
    selected = ""
    post_calls = []

    def review_case(review):
        if mode == "missing_case":
            return None
        restore = store.get(review.worker_run_id, "restore-source")
        return ObservedPostCase(
            case_id=selected, run_id=review.worker_run_id,
            source_transaction_id="source", source_sha256=review.capsule.source_sha256,
            owner_read_transaction_id="a-get", requester_read_transaction_id="b-get",
            owner_restore_transaction_id="restore-source",
            owner_restore_sha256=_digest(restore) if restore else "0" * 64,
            owner_identity_transaction_id="a-me", requester_identity_transaction_id="b-me",
            owner_principal_id="A", requester_principal_id="B", identity_pointer="/principal",
            owner_context_id="a", requester_context_id="b", owner_object_id="A",
            requester_object_id="B", object_pointer="/id", version_pointer="/version",
            audit_pointer="/audit", mutation={"location": "json", "pointer": "/account_id"},
            cross_call_id="cross", restore_call_id="restore", policy_evidence_ref="reviewed",
            policy_complete=True, isolated_object=mode != "untrusted_audit",
            unique_test_value="unique-case-value",
            expected_final_sha256=_digest(final_a), source_b_pre_id="b-pre",
            source_b_post_id="b-post", source_b_final_id="b-final",
            source_may_change=False, requester_object_url=OWN,
            source_worker_run_id=review.capsule.source_worker_id,
        )

    def approve_cross(preview):
        return (
            _grant(auth, "b", "cross", "cross", cross_body, URL, selected,
                   preview.case.source_sha256, run_id=preview.case.run_id),
            _grant(auth, "a", "restore", "owner_restore", restore_body, URL, selected,
                   preview.case.source_sha256, run_id=preview.case.run_id),
        )

    registry = ObservedPostRegistry(
        (), case_reviewer=review_case, grant_reviewer=approve_cross
    )

    def capture(_args, context):
        nonlocal selected
        _saved(store, auth, "b-pre", "b", "GET", OWN, state_b, run_id=context.run_id)
        request = _prepared(
            auth, "b", "POST", URL, source_body, {"Content-Type": "application/json"}
        )
        selected = observed_post_candidate_id(
            URL, "source", prepared_request_digest(
                "POST", URL, request.headers.multi_items(), request.content
            ), "json", json.dumps({"pointer": "/account_id"}, sort_keys=True), "B",
        )
        gate.grant(_grant(
            auth, "b", "source", "source", source_body, URL, selected,
            run_id=context.run_id,
        ))
        assert gate.check(
            channel="tool", run_id=context.run_id, call_id="source", method="POST",
            url=URL, headers=request.headers.multi_items(), body=request.content,
            auth_context_id="b", auth_snapshot_id=auth.snapshot_id("b", URL),
            principal_id="B",
        )
        assert gate.check(
            channel="proxy", run_id=context.run_id, call_id="source", method="POST",
            url=URL, headers=request.headers.multi_items(), body=request.content,
        )
        _saved(
            store, auth, "source", "b", "POST", URL, {"ok": True}, source_body,
            run_id=context.run_id,
        )
        _saved(store, auth, "b-post", "b", "GET", OWN, state_b, run_id=context.run_id)
        _saved(store, auth, "b-final", "b", "GET", OWN, state_b, run_id=context.run_id)
        return ToolOutput("captured")

    def inspect(_args, context):
        capsule = store.pinned_observed_post(context.run_id)
        observed.append((registry.selected_candidate(context.run_id),
                         capsule.candidate_id if capsule else "", context.run_id))
        if mode != "missing_case":
            _saved(store, auth, "a-me", "a", "GET", "https://site.test/me",
                   {"principal": "A"}, run_id=context.run_id)
            _saved(store, auth, "b-me", "b", "GET", "https://site.test/me",
                   {"principal": "B"}, run_id=context.run_id)
            if mode != "missing_owner":
                _saved(store, auth, "a-get", "a", "GET", OWNER, state_a,
                       run_id=context.run_id)
            _saved(store, auth, "b-get", "b", "GET", OWN, state_b,
                   run_id=context.run_id)
            if mode != "missing_restore":
                _saved(store, auth, "restore-source", "a", "POST", URL,
                       {"ok": True}, restore_body, run_id=context.run_id)

        def respond(request):
            if request.url.path == "/me":
                principal = "A" if request.headers.get("Authorization") == "Bearer A" else "B"
                return httpx.Response(
                    200, json={"principal": principal},
                    headers={"Cache-Control": "no-store"},
                )
            if request.method == "POST":
                restoring = b'"value":"old"' in request.content
                call_id = "restore" if restoring else "cross"
                post_calls.append(call_id)
                assert gate.check(
                    channel="proxy", run_id=context.run_id, call_id=call_id,
                    method="POST", url=URL, headers=request.headers.multi_items(),
                    body=request.content,
                )
                state_a.update(final_a if restoring else {
                    "id": "A", "value": "unique-case-value", "version": 2,
                    "audit": ["cross"],
                })
                return httpx.Response(200, json={"ok": True},
                                      headers={"Cache-Control": "no-store"})
            return httpx.Response(
                200, json=state_a if request.url.path == "/objects/A" else state_b,
                headers={"Cache-Control": "no-store"},
            )

        case_tool = bola_observed_post_case_tool(
            registry, store, auth, ToolLimits(), DefaultPolicyGuard(policy), gate,
            transport=httpx.MockTransport(respond),
        )
        result = case_tool.handler({"case_id": selected}, ToolContext(
            context.run_id, context.call_id, frozenset(store.ids(context.run_id))
        ))
        assert json.loads(result.content)["status"] == (
            "FAIL" if mode == "restored" else "REVIEW"
        )
        assert (store.get(context.run_id, "cross") is not None) == (mode == "restored")
        return ToolOutput(result.content)

    def pin(worker_id, _parent, _intent):
        if store.get(worker_id, "source") is not None:
            store.pin_observed_post(
                worker_id, "source", source_sha256=_digest(store.get(worker_id, "source")),
                b_pre_id="b-pre", b_post_id="b-post", b_final_id="b-final",
                auth=auth, gate=gate,
                b_context_id="b", b_object_id="B", b_object_url=OWN,
                b_object_pointer="/id",
            )

    tools = ToolRegistry()
    schema = {"type": "object", "properties": {}, "additionalProperties": False}
    tools.register_all((
        ToolSpec("capture", "Capture normal source", schema, capture),
        ToolSpec("inspect", "Inspect selected case", schema, inspect),
    ))
    policy = PolicyConfig(
        allowed_hosts=("site.test",),
        approvals=(Approval("post", "http_send", "POST", URL, max_calls=2),),
    )
    model = ScriptedClient([
        ModelResponse(
            Message("assistant", tool_calls=(ToolCall("source", "capture", {}),)),
            FinishReason.TOOL_CALLS,
        ),
        ModelResponse(Message("assistant", "source done"), FinishReason.STOP),
        ModelResponse(
            Message("assistant", tool_calls=(ToolCall("inspect", "inspect", {}),)),
            FinishReason.TOOL_CALLS,
        ),
        ModelResponse(Message("assistant", "review"), FinishReason.STOP),
    ])
    config = HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path, policy=policy)
    worker = _LoopIntentWorker(
        model=model, registry=tools, snapshot=worker_profiles.load_snapshot(),
        executor=DefaultToolExecutor(tools, DefaultPolicyGuard(policy), config.tools),
        store=store, config=config, system_prompt="mock", output_guard=PatternOutputGuard(),
        run_dir=tmp_path, candidate_policy=policy, source_pin_callback=pin,
        observed_post_registry=registry,
    )

    class Planner:
        def __init__(self):
            self.round = 0

        def decide(self, _spec, state, **_kwargs):
            self.round += 1
            if self.round == 1:
                intent = IntentTask(
                    "source-intent", "source", "capture", "", ("capture",), 4, 2
                )
            elif self.round == 2:
                assert any(c.candidate_id == selected for c in state.bola_candidates)
                intent = IntentTask(
                    "verify-intent", "verify", "inspect", "", ("inspect",), 4, 2,
                    bola_candidate_id=selected,
                )
            else:
                return PlannerDecision(self.round, PlannerAction.COMPLETE, "review", ())
            return PlannerDecision(self.round, PlannerAction.CONTINUE, "continue", (intent,))

        def finalize(self, *_args, **_kwargs):
            return PlannerFinalization(text="review")

    result = ExplorationEngine(Planner(), worker).run(ObjectiveSpec(
        "Check observed POST", constraints=RunConstraints(max_rounds=3)
    ))
    assert result.state.bola_candidates
    assert len(observed) == 1
    assert observed[0][0] == observed[0][1] == selected
    assert any(
        activity.tool_name == "inspect" and activity.status.value == "ok"
        for summary in result.state.summaries for activity in summary.tool_activities
    )
    assert post_calls == (["cross", "restore"] if mode == "restored" else [])


def test_source_b_restore_requires_reviewed_version_audit_and_exact_success():
    auth = AuthContextStore()
    for context_id, principal in (("a", "A"), ("b", "B")):
        auth.register(
            context_id, origin="https://site.test",
            headers={"Authorization": f"Bearer {principal}"},
            principal_id=principal, owned_object_ids=frozenset({principal}),
            delegated_object_ids=frozenset(),
        )
    store = TransactionStore(durable_sink=_ProxyReceiptSink())
    b_pre = {"id": "B", "value": "old", "version": 1, "audit": []}
    b_post = {"id": "B", "value": "new", "version": 2, "audit": ["source"]}
    b_final = {"id": "B", "value": "old", "version": 3,
               "audit": ["source", "restore"]}
    a_pre = {"id": "A", "value": "old", "version": 1, "audit": []}
    source_body = '{"account_id":"B","value":"unique-case-value"}'
    b_restore_body = '{"account_id":"B","value":"old"}'
    a_restore_body = '{"account_id":"A","value":"old"}'
    _saved(store, auth, "a-me", "a", "GET", "https://site.test/me", {"principal": "A"})
    _saved(store, auth, "b-me", "b", "GET", "https://site.test/me", {"principal": "B"})
    _saved(store, auth, "a-get", "a", "GET", OWNER, a_pre)
    _saved(store, auth, "b-get", "b", "GET", OWN, b_pre)
    _saved(store, auth, "b-pre", "b", "GET", OWN, b_pre)
    source = _saved(store, auth, "source", "b", "POST", URL, {"ok": True}, source_body)
    _saved(store, auth, "b-post", "b", "GET", OWN, b_post)
    b_restore = _saved(
        store, auth, "b-restore", "b", "POST", URL, {"ok": True}, b_restore_body
    )
    _saved(store, auth, "b-final", "b", "GET", OWN, b_final)
    a_restore = _saved(
        store, auth, "a-restore-source", "a", "POST", URL,
        {"ok": True}, a_restore_body,
    )
    source_hash = _digest(source)
    candidate_id = observed_post_candidate_id(
        URL, "source", source["execution"]["prepared_request_sha256"],
        "json", json.dumps({"pointer": "/account_id"}, sort_keys=True), "B",
    )
    source_grant = replace(
        _grant(auth, "b", "source", "source", source_body, URL, candidate_id),
        source_side_effect_free=False, required_restore_call_id="b-restore",
    )
    gate = BolaPostGate([URL], (
        source_grant,
        _grant(
            auth, "b", "b-restore", "requester_restore", b_restore_body, URL,
            candidate_id, source["execution"]["prepared_request_sha256"],
        ),
    ))
    for call_id, body in (("source", source_body), ("b-restore", b_restore_body)):
        request = _prepared(
            auth, "b", "POST", URL, body, {"Content-Type": "application/json"}
        )
        assert gate.check(
            channel="tool", run_id="run", call_id=call_id, method="POST", url=URL,
            headers=request.headers.multi_items(), body=request.content,
            auth_context_id="b", auth_snapshot_id=auth.snapshot_id("b", URL),
            principal_id="B",
        )
        assert gate.check(
            channel="proxy", run_id="run", call_id=call_id, method="POST", url=URL,
            headers=request.headers.multi_items(), body=request.content,
        )
    states = (b_pre, b_post, b_final)
    case = ObservedPostCase(
        case_id=candidate_id, run_id="run", source_transaction_id="source",
        source_sha256=source_hash, owner_read_transaction_id="a-get",
        requester_read_transaction_id="b-get",
        owner_restore_transaction_id="a-restore-source",
        owner_restore_sha256=_digest(a_restore),
        owner_identity_transaction_id="a-me", requester_identity_transaction_id="b-me",
        owner_principal_id="A", requester_principal_id="B", identity_pointer="/principal",
        owner_context_id="a", requester_context_id="b", owner_object_id="A",
        requester_object_id="B", object_pointer="/id", version_pointer="/version",
        audit_pointer="/audit", mutation={"location": "json", "pointer": "/account_id"},
        cross_call_id="cross", restore_call_id="a-restore", policy_evidence_ref="reviewed",
        policy_complete=True, isolated_object=True, unique_test_value="unique-case-value",
        expected_final_sha256=_digest(a_pre), source_b_pre_id="b-pre",
        source_b_post_id="b-post", source_b_final_id="b-final", source_may_change=True,
        requester_object_url=OWN,
        source_b_restore_id="b-restore", source_b_expected_final_sha256=_digest(b_final),
        source_b_reviewed_version_hashes=tuple(_digest(s["version"]) for s in states),
        source_b_reviewed_audit_hashes=tuple(_digest(s["audit"]) for s in states),
    )
    context = ToolContext("run", "case", frozenset(store.ids("run")))
    _preflight(case, context, store, auth, gate, require_derived_grants=False)
    # Each substituted read still has matching sender/proxy and auth receipts.
    # The case must reject the changed object URL, account context and body ID.
    b_read = store.get("run", "b-post")
    original_read = deepcopy(b_read)
    original_receipt = store.traffic_store.records[("run", "run", "b-post")]
    for context_id, url, state in (
        ("b", "https://site.test/objects/other", b_post),
        ("a", OWN, b_post),
        ("b", OWN, {**b_post, "id": "other"}),
    ):
        request = _prepared(auth, context_id, "GET", url)
        b_read["request"].update(
            url=url, auth_context_id=context_id,
            headers=[{"name": k, "value": v} for k, v in request.headers.multi_items()],
        )
        b_read["response"]["body"]["text"] = json.dumps(state)
        b_read["execution"].update(
            auth_snapshot_id=auth.snapshot_id(context_id, url),
            prepared_request_sha256=prepared_request_digest(
                "GET", url, request.headers.multi_items(), request.content,
            ),
        )
        store.traffic_store.records[("run", "run", "b-post")] = SimpleNamespace(
            source="proxy", method="GET", url=url,
            record={"execution": {
                "proxy_request_sha256": b_read["execution"]["prepared_request_sha256"],
                "upstream_dispatched": True,
            }},
        )
        assert attested_capture(store, auth, "run", b_read)
        with pytest.raises(ValueError):
            _preflight(case, context, store, auth, gate, require_derived_grants=False)
        b_read.clear()
        b_read.update(deepcopy(original_read))
        store.traffic_store.records[("run", "run", "b-post")] = original_receipt
    for call_id in ("source", "b-restore"):
        key = ("run", call_id)
        approved = gate._grants[key]
        gate._grants[key] = replace(approved, principal_id="A")
        with pytest.raises(ValueError):
            _preflight(case, context, store, auth, gate, require_derived_grants=False)
        gate._grants[key] = approved
    with pytest.raises(ValueError):
        _preflight(
            replace(case, source_b_reviewed_audit_hashes=()), context,
            store, auth, gate, require_derived_grants=False,
        )
    b_restore["response"]["status"] = 500
    with pytest.raises(ValueError):
        _preflight(case, context, store, auth, gate, require_derived_grants=False)
    case_tool = bola_observed_post_case_tool(
        ObservedPostRegistry((case,)), store, auth, ToolLimits(),
        DefaultPolicyGuard(PolicyConfig(allowed_hosts=("site.test",))), gate,
        transport=httpx.MockTransport(lambda _: pytest.fail("no cross POST allowed")),
    )
    result = json.loads(case_tool.handler({"case_id": candidate_id}, context).content)
    assert result["status"] == "REVIEW"
    assert result["manual_recovery_required"] is True
    assert store.get("run", "cross") is None
    b_restore["response"]["status"] = 200
    owner_ids = ("a-me", "b-me", "a-get", "b-get", "a-restore-source")
    owner_records = [deepcopy(store.get("run", item)) for item in owner_ids]
    sink = store.traffic_store
    store.bind_worker("run", "parent", "source-intent")
    for (_parent, worker, tx_id), receipt in tuple(sink.records.items()):
        if worker == "run":
            sink.records[("parent", worker, tx_id)] = receipt
    for bad_binding in (
        {"b_object_url": "https://site.test/objects/other"},
        {"b_context_id": "a"},
        {"b_object_id": "other"},
    ):
        binding = dict(
            b_context_id="b", b_object_id="B", b_object_url=OWN,
            b_object_pointer="/id",
        )
        binding.update(bad_binding)
        with pytest.raises(ValueError):
            store.pin_observed_post(
                "run", "source", verifier_intent_id="verify-intent",
                source_sha256=source_hash, b_pre_id="b-pre", b_post_id="b-post",
                b_restore_id="b-restore", b_final_id="b-final", auth=auth, gate=gate,
                **binding,
            )
    b_read = store.get("run", "b-post")
    original_url = b_read["request"]["url"]
    swapped_url = "https://site.test/objects/other"
    request = _prepared(auth, "b", "GET", swapped_url)
    original_hash = b_read["execution"]["prepared_request_sha256"]
    original_snapshot = b_read["execution"]["auth_snapshot_id"]
    original_receipt = sink.records[("parent", "run", "b-post")]
    b_read["request"]["url"] = swapped_url
    b_read["execution"]["auth_snapshot_id"] = auth.snapshot_id("b", swapped_url)
    b_read["execution"]["prepared_request_sha256"] = prepared_request_digest(
        "GET", swapped_url, request.headers.multi_items(), request.content,
    )
    sink.records[("parent", "run", "b-post")] = SimpleNamespace(
        source="proxy", method="GET", url=swapped_url,
        record={"execution": {
            "proxy_request_sha256": b_read["execution"]["prepared_request_sha256"],
            "upstream_dispatched": True,
        }},
    )
    assert attested_capture(store, auth, "run", b_read)
    with pytest.raises(ValueError):
        store.pin_observed_post(
            "run", "source", verifier_intent_id="verify-intent",
            source_sha256=source_hash, b_pre_id="b-pre", b_post_id="b-post",
            b_restore_id="b-restore", b_final_id="b-final", auth=auth, gate=gate,
            b_context_id="b", b_object_id="B", b_object_url=OWN,
            b_object_pointer="/id",
        )
    b_read["request"]["url"] = original_url
    b_read["execution"]["auth_snapshot_id"] = original_snapshot
    b_read["execution"]["prepared_request_sha256"] = original_hash
    sink.records[("parent", "run", "b-post")] = original_receipt
    store.pin_observed_post(
        "run", "source", verifier_intent_id="verify-intent",
        source_sha256=source_hash, b_pre_id="b-pre", b_post_id="b-post",
        b_restore_id="b-restore", b_final_id="b-final", auth=auth, gate=gate,
        b_context_id="b", b_object_id="B", b_object_url=OWN,
        b_object_pointer="/id",
    )
    store.discard("run")
    store.bind_worker("verify", "parent", "verify-intent")
    for saved in owner_records:
        saved["run_id"] = "verify"
        raw = a_restore_body.encode() if saved["transaction_id"] == "a-restore-source" else None
        store.add("verify", saved, raw_request_body=raw)
    transferred = replace(
        case, run_id="verify", source_worker_run_id="run",
        owner_restore_sha256=_digest(store.get("verify", "a-restore-source")),
    )
    transfer_context = ToolContext("verify", "case", frozenset(store.ids("verify")))
    _preflight(
        transferred, transfer_context, store, auth, gate,
        require_derived_grants=False,
    )
    store._pinned_observed_posts["parent"].b_records["b-restore"]["response"]["status"] = 500
    with pytest.raises(ValueError):
        _preflight(
            transferred, transfer_context, store, auth, gate,
            require_derived_grants=False,
        )
    transferred_tool = bola_observed_post_case_tool(
        ObservedPostRegistry((transferred,)), store, auth, ToolLimits(),
        DefaultPolicyGuard(PolicyConfig(allowed_hosts=("site.test",))), gate,
        transport=httpx.MockTransport(lambda _: pytest.fail("no cross POST allowed")),
    )
    transferred_result = json.loads(transferred_tool.handler(
        {"case_id": candidate_id}, transfer_context
    ).content)
    assert transferred_result["status"] == "REVIEW"
    assert transferred_result["manual_recovery_required"] is True
    assert store.get("verify", "cross") is None
