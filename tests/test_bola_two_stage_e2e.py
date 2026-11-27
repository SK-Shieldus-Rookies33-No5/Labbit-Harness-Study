"""Offline two-stage GET case, from observed lists through a detached audit."""

import hashlib
import json
import shutil
import sqlite3

import httpx

from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.report.exporter import render_report_json
from base_harness.run_db import SCHEMA, VERSION, RunDB
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.builtin.bola.list_receipts import (
    BolaListReceiptRegistry,
    bola_pin_account_list_tool,
)
from base_harness.tools.builtin.common.auth_handoff import auth_context_handoff_tool
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    BolaApiCandidate,
    BolaReadVerification,
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    IntentExecutionSummary,
    ObjectiveSpec,
    RunLifecycleStatus,
    StopReason,
    ToolCall,
    ToolContext,
    Verdict,
)


def test_observed_lists_claim_exact_reads_verify_and_restore(tmp_path):
    origin = "https://bank.test"
    candidate = "bola_aaaaaaaaaaaaaaaa"
    template = origin + "/api/accounts/{object}"
    identity = {
        "a": "11111111-1111-4111-8111-111111111111",
        "b": "22222222-2222-4222-8222-222222222222",
    }
    object_ids = {"a": "A1", "b": "B2"}
    sent = []

    def respond(request):
        account = request.headers["Authorization"].split()[-1]
        sent.append((account, str(request.url)))
        if request.url.path == "/api/users/me":
            body = {"id": identity[account]}
        elif request.url.path == "/api/accounts":
            body = {"accounts": [{"id": object_ids[account]}]}
        else:
            body = {"id": request.url.path.rsplit("/", 1)[-1]}
        return httpx.Response(200, headers={"Cache-Control": "no-store"}, json=body)

    traffic = TransactionStore()
    auth = AuthContextStore()
    private_path = tmp_path / "private" / "list.sqlite3"
    receipts = BolaListReceiptRegistry(traffic, auth, db_path=private_path)
    request_tool = http_tools(
        traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
    )[0]
    pin_tool = bola_pin_account_list_tool(receipts)
    handoff = auth_context_handoff_tool(auth, traffic)
    pinned = {}
    expected_hashes = {}

    for account in ("a", "b"):
        worker = "list-" + account
        context = "ctx-" + account
        traffic.bind_worker(worker, "run", "collect-" + account)
        receipts.bind_selected_candidate(worker, candidate)
        auth.register(context, origin=origin, headers={"Authorization": "Bearer " + account})
        auth.begin_account_login("run", origin, account)
        auth.finish_account_login("run", origin, account, context)
        assert not request_tool.handler(
            {"url": origin + "/api/users/me", "auth_context_id": context},
            ToolContext(worker, "me"),
        ).is_error
        assert not handoff.handler(
            {"action": "publish", "origin": origin, "account_id": account,
             "auth_context_id": context, "transaction_id": "me", "identity_field": "id"},
            ToolContext(worker, "publish"),
        ).is_error
        assert not request_tool.handler(
            {"url": origin + "/api/accounts", "auth_context_id": context},
            ToolContext(worker, "list"),
        ).is_error
        source = traffic.get(worker, "list")
        expected_hashes[account] = (
            hashlib.sha256(json.dumps(
                source, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            ).encode()).hexdigest(),
            hashlib.sha256(source["response"]["body"]["text"].encode()).hexdigest(),
        )
        pinned[account] = json.loads(pin_tool.handler(
            {"candidate_id": candidate, "account_id": account, "auth_context_id": context,
             "identity_transaction_id": "me", "list_transaction_id": "list"},
            ToolContext(worker, "pin"),
        ).content)["receipt_id"]
        traffic.discard(worker)

    owner_url, own_url = receipts.derive_pair(
        "run", candidate, template, pinned["a"], pinned["b"]
    )
    assert (owner_url, own_url) == (
        origin + "/api/accounts/A1", origin + "/api/accounts/B2"
    )
    claim = receipts.claim_pair(
        "run", candidate, "case", "owner-grant", template,
        pinned["a"], pinned["b"], {owner_url: 2, own_url: 1},
        approved_grants=(
            (owner_url, "GET", 2, "owner-grant"),
            (own_url, "GET", 1, "own-grant"),
        ),
    )
    traffic.bind_worker("case-worker", "run", "case")
    gate = BolaReadGate(traffic, auth, receipts)
    gate.arm("case-worker", claim)
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.test",)), require_http_permissions=True
    )
    guard.grant_http_permission(Approval(
        "owner-grant", "http_request", "GET", owner_url, max_calls=2
    ))
    guard.grant_http_permission(Approval(
        "own-grant", "http_request", "GET", own_url, max_calls=1
    ))
    registry = ToolRegistry()
    registry.register(http_tools(
        traffic, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond),
        bola_read_gate=gate,
    )[0])
    executor = DefaultToolExecutor(registry, guard, ToolLimits(), bola_read_gate=gate)
    before = len(sent)

    def call(call_id, url, context):
        return executor.execute(
            ToolCall(call_id, "http_request", {"url": url, "auth_context_id": context}),
            ToolContext("case-worker", call_id),
        )

    assert not call("wrong-first", own_url, "ctx-b").ok
    assert len(sent) == before
    assert guard._permission_used == {}
    for call_id, url, context in (
        ("owner", owner_url, "ctx-a"),
        ("own", own_url, "ctx-b"),
        ("cross", owner_url, "ctx-b"),
    ):
        assert call(call_id, url, context).ok
    assert sent[before:] == [
        ("a", owner_url), ("b", own_url), ("b", owner_url)
    ]
    assert gate.dispatched_ids("case-worker") == ("owner", "own", "cross")
    assert guard._permission_used == {"owner-grant": 2, "own-grant": 1}

    verification = bola_case_tools(traffic, auth, read_gate=gate)[0].handler(
        {"operation": "read", "case_id": candidate,
         "owner_receipt_id": pinned["a"], "requester_receipt_id": pinned["b"],
         "transaction_ids": ["owner", "own", "cross"],
         "owner_context_id": "ctx-a", "requester_context_id": "ctx-b",
         "location": "path", "path_index": 2, "object_pointer": "/id"},
        ToolContext("case-worker", "verify", frozenset({"owner", "own", "cross"})),
    )
    assert not verification.is_error
    finding = verification.findings[0]
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code == "AUTHENTICATION_UNVERIFIED"

    # The private receipts and the public revision are copied after writers close.
    detached_private = tmp_path / "detached-private.sqlite3"
    shutil.copy2(private_path, detached_private)
    with sqlite3.connect(detached_private) as db:
        rows = db.execute("SELECT metadata_json FROM list_receipts").fetchall()
        stored_claim = json.loads(db.execute(
            "SELECT metadata_json FROM list_claims"
        ).fetchone()[0])
    assert len(rows) == 2
    for row in rows:
        value = json.loads(row[0])
        assert value["claimed_intent_id"] == "case"
        assert (value["source_sha256"], value["response_sha256"]) == expected_hashes[
            value["account_id"]
        ]
    assert stored_claim["approval_id"] == "owner-grant"
    assert stored_claim["approved_calls"] == [[owner_url, 2], [own_url, 1]]
    assert stored_claim["approved_grants"] == [
        [owner_url, "GET", 2, "owner-grant"], [own_url, "GET", 1, "own-grant"]
    ]

    summary = IntentExecutionSummary(
        "case", "case-worker", 2, "verify selected GET", template,
        StopReason.COMPLETED, "Object reads require policy review", 4, 4,
        findings=(finding,), transaction_ids=("owner", "own", "cross"),
        bola_read_verifications=(BolaReadVerification(
            "verify", ("owner", "own", "cross"), (owner_url, own_url, owner_url)
        ),),
    )
    state = ExplorationState(
        "run", round_index=2, summaries=(summary,), findings=(finding,),
        bola_candidates=(BolaApiCandidate(
            candidate, "GET", template, "javascript", "discover", "discover-worker",
            "inventory", "bundle",
        ),),
    )
    public = render_report_json(EngineRunResult(
        "run", ObjectiveSpec("Check selected BOLA GET"), RunLifecycleStatus.COMPLETED,
        EngineStopReason.PLANNER_COMPLETED, state,
    )).encode()
    assert b"Bearer a" not in public and b"Bearer b" not in public
    assert pinned["a"].encode() not in public and pinned["b"].encode() not in public
    report_path = tmp_path / "writer" / "run.sqlite3"
    report_path.parent.mkdir()
    with sqlite3.connect(report_path) as db:
        db.executescript(SCHEMA)
        db.execute("INSERT INTO archive(singleton,run,version,head) VALUES(1,?,?,0)",
                   ("run", VERSION))
        db.execute("INSERT INTO public_reports VALUES(?,?,?,?)", (
            0, json.dumps({"run_id": "run", "revision": 0}), public, b"# report\n"
        ))
    detached_public = tmp_path / "detached-public.sqlite3"
    shutil.copy2(report_path, detached_public)
    assert RunDB(detached_public).report("run", "json", 0) == public
    restored = json.loads(RunDB(detached_public).report("run", "json", 0))
    assert restored["state"]["summaries"][0]["bola_read_verifications"][0][
        "request_urls"
    ] == [owner_url, own_url, owner_url]
    assert restored["state"]["findings"][0]["verdict"] == "REVIEW"
