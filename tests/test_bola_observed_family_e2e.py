"""Offline BOLA evidence flow across browser preview, sender, family and report."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from support.bola_coverage_bank import settle_executed_case

from base_harness.bola_coverage import candidate_attempts
from base_harness.bola_post_gate import prepared_request_digest
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.report.exporter import render_report_json
from base_harness.run_db import SCHEMA, VERSION, RunDB
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.case import bola_case_tools
from base_harness.tools.builtin.bola.family_receipts import BolaFamilyReceiptRegistry
from base_harness.tools.builtin.bola.normal_capture import (
    BrowserObservation,
    NormalFlowApproval,
    NormalFlowApprovalLedger,
    NormalRequestPreviewRegistry,
    browser_observe_normal_request_tool,
)
from base_harness.tools.builtin.bola.operator_proof import OperatorProofRegistry
from base_harness.tools.builtin.bola.preview_sender import (
    ExactPreviewReadGrant,
    bola_send_normal_preview_tool,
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
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    RunLifecycleStatus,
    StopReason,
    ToolCall,
    ToolContext,
    Verdict,
)

ORIGIN = "https://bank.test"
FAMILY = "documents"
LIST_URL = ORIGIN + "/api/documents"
TEMPLATE = ORIGIN + "/api/documents/{object}"
PRINCIPALS = {
    "a": "11111111-1111-4111-8111-111111111111",
    "b": "22222222-2222-4222-8222-222222222222",
}
OBJECTS = {"a": "D1", "b": "D2"}


def _browser_args(account: str, method: str, url: str) -> dict:
    return {
        "login_url": ORIGIN + "/api/login",
        "page_url": ORIGIN + "/login",
        "action_page_url": ORIGIN + "/" + FAMILY,
        "expected_url": url,
        "expected_method": method,
        "user_id": account,
        "password": "private-password-" + account,
        "user_selector": "#user",
        "password_selector": "#password",
        "submit_selector": "#submit",
        "action_selectors": ["#open"],
        "storage_key": "auth",
        "token_field": "token",
        "context_label": account,
        "account_id": account,
        "approval_ref": "operator-" + account,
    }


def _review_normal(**kwargs):
    expiry = datetime.now(UTC) + timedelta(minutes=5)
    requests = dict(kwargs["allowed_requests"])
    key = (kwargs["preview_method"], kwargs["preview_url"])
    requests[key] = requests.get(key, 0) + 1
    return tuple(
        NormalFlowApproval(
            kwargs["run_id"], kwargs["worker_run_id"], kwargs["intent_id"],
            kwargs["approval_ref"], kwargs["account_id"], method, url, count, expiry,
        )
        for (method, url), count in requests.items()
    )


def _review_preview(preview, transaction_id):
    return ExactPreviewReadGrant(
        preview.run_id, preview.worker_run_id, preview.intent_id,
        preview.account_id, preview.approval_ref, preview.preview_id,
        transaction_id, "GET", preview.url, preview.auth_context_id,
        preview.auth_snapshot_id, preview.request_sha256,
        datetime.now(UTC) + timedelta(minutes=2), True,
    )


def _manifest(registry, receipt_ids):
    receipts = [registry.receipt(receipt_ids[account]) for account in ("a", "b")]
    return {
        "version": 2,
        "run_id": "run",
        "candidate_id": "candidate",
        "origin": ORIGIN,
        "family": FAMILY,
        "method": "GET",
        "route_template": TEMPLATE,
        "id_location": "path",
        "path_index": 2,
        "list_url": LIST_URL,
        "list_pointer": "/items",
        "list_id_pointer": "/id",
        "detail_id_pointer": "/id",
        "source_review_ref": "reviewed-" + FAMILY,
        "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
        "reviewed_by": "operator-family-review",
        "accounts": [
            {
                "role": "owner" if account == "a" else "requester",
                "account_id": receipt.account_id,
                "expected_principal_id": receipt.observed_uuid,
                "receipt_id": receipt.receipt_id,
                "identity_transaction_id": receipt.identity_transaction_id,
                "list_transaction_id": receipt.list_transaction_id,
                "detail_transaction_id": receipt.detail_transaction_id,
                "source_sha256": receipt.source_sha256,
                "source_capture_sha256": receipt.source_capture_sha256,
                "list_sha256": receipt.list_sha256,
                "detail_sha256": receipt.detail_sha256,
                "list_response_sha256": receipt.list_response_sha256,
                "detail_response_sha256": receipt.detail_response_sha256,
                "owned_object_ids": [receipt.object_id],
                "delegated_object_ids": [],
                "shared_object_ids": [],
                "owned_complete": True,
                "delegated_complete": True,
                "shared_complete": True,
            }
            for account, receipt in zip(("a", "b"), receipts, strict=True)
        ],
    }


@pytest.mark.parametrize(
    ("family", "object_ids"),
    [
        ("documents", {"a": "D1", "b": "D2"}),
        ("orders", {"a": "O1", "b": "O2"}),
    ],
)
def test_observed_get_family_read_review_and_detached_public_revision(
    tmp_path, monkeypatch, family, object_ids,
):
    monkeypatch.setitem(globals(), "FAMILY", family)
    monkeypatch.setitem(globals(), "LIST_URL", ORIGIN + f"/api/{family}")
    monkeypatch.setitem(globals(), "TEMPLATE", ORIGIN + f"/api/{family}/{{object}}")
    monkeypatch.setitem(globals(), "OBJECTS", object_ids)
    sent: list[tuple[str, str, str]] = []

    def respond(request):
        actor = request.headers["Authorization"].split()[-1]
        sent.append((actor, request.method, str(request.url)))
        if request.url.path == "/api/users/me":
            body = {"id": PRINCIPALS[actor]}
        elif request.url.path == f"/api/{FAMILY}":
            body = {"items": [{"id": OBJECTS[actor]}]}
        elif actor == "b" and request.url.path.endswith("/" + OBJECTS["a"]):
            return httpx.Response(
                404, headers={"Cache-Control": "no-store"}, json={"error": "missing"}
            )
        else:
            body = {"id": request.url.path.rsplit("/", 1)[-1]}
        return httpx.Response(200, headers={"Cache-Control": "no-store"}, json=body)

    traffic, auth, previews = TransactionStore(), AuthContextStore(), NormalRequestPreviewRegistry()
    transport = httpx.MockTransport(respond)
    request = http_tools(traffic, ToolLimits(), auth_store=auth, transport=transport)[0]
    handoff = auth_context_handoff_tool(auth, traffic)
    family_path = tmp_path / "private" / "family.sqlite3"
    family = BolaFamilyReceiptRegistry(
        traffic, auth, source_reviewer=lambda _source: True, db_path=family_path,
    )
    receipt_ids = {}
    preview_source_hash = ""
    captured_detail_hash = ""
    captured_response_hash = ""
    for actor in ("a", "b"):
        worker, context = "collect-" + actor, "ctx-" + actor
        detail_url = TEMPLATE.replace("{object}", OBJECTS[actor])
        if actor == "a":
            # The browser aborts the target. The later common sender creates the only source tx.
            browser_worker = "browser-a"
            traffic.bind_worker(browser_worker, "run", "normal-a")
            args = _browser_args(actor, "GET", detail_url)
            with httpx.Client(transport=transport) as client:
                prepared = client.build_request(
                    "GET", detail_url, headers={"Authorization": "Bearer a"}
                )
            browser_headers = tuple(prepared.headers.multi_items())
            browser = browser_observe_normal_request_tool(
                traffic, auth, PolicyConfig(allowed_hosts=("bank.test",)),
                approval_ledger=NormalFlowApprovalLedger(),
                run_id="run", worker_run_id=browser_worker, intent_id="normal-a",
                operator_review_provider=_review_normal, previews=previews,
                runner=lambda _args, _policy, _timeout, _requests, lease, headers=browser_headers: (
                    lease.consume("POST", _args["login_url"]), lease.mark_preview(),
                    BrowserObservation(
                        "GET", _args["expected_url"], headers, b"", None, (), b"", False,
                        False, 4, 1, "a",
                    ),
                )[-1],
            )
            before = len(sent)
            observed = browser.handler(args, ToolContext(browser_worker, "preview"))
            assert not observed.is_error, observed.content
            assert json.loads(observed.content)["source_eligible"] is False
            assert len(sent) == before
            assert traffic.get(browser_worker, "preview") is None
            source_worker, source_context = browser_worker, "browser-a-a"
        else:
            traffic.bind_worker(worker, "run", "collect-" + actor)
            auth.register(context, origin=ORIGIN, headers={"Authorization": "Bearer " + actor})
            auth.begin_account_login("run", ORIGIN, actor)
            auth.finish_account_login("run", ORIGIN, actor, context)
            source_worker, source_context = worker, context
        assert not request.handler(
            {"url": ORIGIN + "/api/users/me", "auth_context_id": source_context},
            ToolContext(source_worker, "me"),
        ).is_error
        assert not handoff.handler(
            {"action": "publish", "origin": ORIGIN, "account_id": actor,
             "auth_context_id": source_context, "transaction_id": "me", "identity_field": "id"},
            ToolContext(source_worker, "publish"),
        ).is_error
        assert not request.handler(
            {"url": LIST_URL, "auth_context_id": source_context},
            ToolContext(source_worker, "list"),
        ).is_error
        if actor == "a":
            sender = bola_send_normal_preview_tool(
                traffic, auth, previews, PolicyConfig(allowed_hosts=("bank.test",)),
                ToolLimits(), reviewer=_review_preview, transport=transport,
                require_proxy_receipt=False,
            )
            actual = sender.handler(
                {"preview_id": "preview"}, ToolContext(browser_worker, "detail")
            )
            assert not actual.is_error, actual.content
            assert json.loads(actual.content)["source_eligible"] is True
            preview_source_hash = traffic.get(browser_worker, "detail")["execution"][
                "prepared_request_sha256"
            ]
            assert preview_source_hash == prepared_request_digest(
                "GET", detail_url, browser_headers, b""
            )
            observed_record = traffic.get(browser_worker, "detail")
            captured_detail_hash = hashlib.sha256(json.dumps(
                observed_record, sort_keys=True, ensure_ascii=False,
                separators=(",", ":"),
            ).encode()).hexdigest()
            captured_response_hash = hashlib.sha256(
                observed_record["response"]["body"]["text"].encode()
            ).hexdigest()
        else:
            assert not request.handler(
                {"url": detail_url, "auth_context_id": context}, ToolContext(worker, "detail")
            ).is_error
        family.bind_source(
            source_worker, "candidate", FAMILY, LIST_URL, TEMPLATE,
            list_pointer="/items", list_id_pointer="/id", detail_id_pointer="/id",
            reviewed_read_ref="reviewed-" + FAMILY, account_id=actor,
            auth_context_id=source_context, list_transaction_id="list",
            detail_transaction_id="detail",
        )
        receipt_ids[actor] = family.pin(
            source_worker, "candidate", actor, source_context, "me", "list", "detail"
        )

    ready = family.ready_pair("run", "candidate", "a", "b")
    assert ready is not None
    manifest = _manifest(family, receipt_ids)
    owner_url, own_url = family.derive_pair(
        "run", "candidate", receipt_ids["a"], receipt_ids["b"]
    )
    claim = family.claim_pair(
        "run", "candidate", "case", receipt_ids["a"], receipt_ids["b"],
        ((owner_url, "GET", 2, "owner-grant"),
         (own_url, "GET", 1, "requester-grant")),
    )
    proof = OperatorProofRegistry(
        manifest, reviewer=lambda _digest: True
    ).attest_family_claim(claim, auth, family)
    assert proof is not None
    assert proof.access(
        family=FAMILY, method="GET", route_template=TEMPLATE,
        context_id=claim.requester_context_id, object_id=OBJECTS["a"],
    ) == "none"

    traffic.bind_worker("case-worker", "run", "case")
    gate = BolaReadGate(traffic, auth, None, family_receipts=family)
    gate.arm("case-worker", claim)
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.test",)), require_http_permissions=True
    )
    guard.grant_http_permission(Approval(
        "owner-grant", "http_request", "GET", owner_url, max_calls=2
    ))
    guard.grant_http_permission(Approval(
        "requester-grant", "http_request", "GET", own_url, max_calls=1
    ))
    tool_registry = ToolRegistry()
    tool_registry.register(http_tools(
        traffic, ToolLimits(), auth_store=auth, transport=transport,
        bola_read_gate=gate,
    )[0])
    executor = DefaultToolExecutor(
        tool_registry, guard, ToolLimits(), bola_read_gate=gate,
    )
    before = len(sent)
    for tx, url, context in (
        ("owner", owner_url, claim.owner_context_id),
        ("own", own_url, claim.requester_context_id),
        ("cross", owner_url, claim.requester_context_id),
    ):
        assert executor.execute(
            ToolCall(tx, "http_request", {"url": url, "auth_context_id": context}),
            ToolContext("case-worker", tx),
        ).ok
    assert sent[before:] == [
        ("a", "GET", owner_url), ("b", "GET", own_url),
        ("b", "GET", owner_url),
    ]
    verification = bola_case_tools(traffic, auth, read_gate=gate)[0].handler(
        {"operation": "read", "case_id": "candidate",
         "owner_receipt_id": receipt_ids["a"],
         "requester_receipt_id": receipt_ids["b"],
         "transaction_ids": ["owner", "own", "cross"],
         "owner_context_id": claim.owner_context_id,
         "requester_context_id": claim.requester_context_id,
         "location": "path", "path_index": 2, "object_pointer": "/id"},
        ToolContext("case-worker", "verify", frozenset({"owner", "own", "cross"})),
    )
    assert not verification.is_error, verification.content
    finding = verification.findings[0]
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code == "AUTHENTICATION_UNVERIFIED"

    summary = IntentExecutionSummary(
        "case", "case-worker", 2, "verify selected GET", TEMPLATE,
        StopReason.COMPLETED, "Identity requires independent sender proof", 4, 4,
        findings=(finding,), transaction_ids=("owner", "own", "cross"),
        bola_read_verifications=(BolaReadVerification(
            "verify", ("owner", "own", "cross"), (owner_url, own_url, owner_url),
            "candidate",
        ),),
    )
    selected = IntentTask(
        "case", "verify selected GET", "read family", "read family",
        ("http_request", "bola_verify_case"), 8, 8,
        bola_candidate_id="candidate",
    )
    state = ExplorationState(
        "run", round_index=2,
        decisions=(PlannerDecision(1, PlannerAction.CONTINUE, "verify", (selected,)),),
        summaries=(summary,), findings=(finding,),
        bola_candidates=(BolaApiCandidate(
            "candidate", "GET", TEMPLATE, "javascript", "discover", "discover-worker",
            "inventory", "bundle",
        ),),
    )
    assert candidate_attempts(state)["candidate"] == summary
    public = render_report_json(EngineRunResult(
        "run", ObjectiveSpec("Check selected BOLA family"),
        RunLifecycleStatus.COMPLETED, EngineStopReason.PLANNER_COMPLETED, state,
    )).encode()
    assert b"Bearer a" not in public and b"Bearer b" not in public
    assert b"private-password" not in public
    report_path = tmp_path / "writer" / "run.sqlite3"
    report_path.parent.mkdir()
    with sqlite3.connect(report_path) as db:
        db.executescript(SCHEMA)
        db.execute(
            "INSERT INTO archive(singleton,run,version,head) VALUES(1,?,?,0)",
            ("run", VERSION),
        )
        db.execute(
            "INSERT INTO public_reports VALUES(?,?,?,?)",
            (0, json.dumps({"run_id": "run", "revision": 0}), public, b"# report\n"),
        )
    detached_private = tmp_path / "detached-family.sqlite3"
    detached_public = tmp_path / "detached-public.sqlite3"
    shutil.copy2(family_path, detached_private)
    shutil.copy2(report_path, detached_public)
    with sqlite3.connect(detached_private) as db:
        receipt = json.loads(db.execute(
            "SELECT metadata_json FROM family_receipts WHERE receipt_id=?",
            (receipt_ids["a"],),
        ).fetchone()[0])
    assert receipt["detail_sha256"] == captured_detail_hash
    assert receipt["detail_response_sha256"] == captured_response_hash
    assert RunDB(detached_public).report("run", "json", 0) == public
    restored = json.loads(RunDB(detached_public).report("run", "json", 0))
    assert restored["state"]["findings"][0]["verdict"] == "REVIEW"
    assert restored["state"]["summaries"][0]["bola_read_verifications"][0][
        "request_urls"
    ] == [owner_url, own_url, owner_url]

    # Coverage stage 1b (design 5.2): the same executed family case in a run that declares
    # BOLA read coverage. The cross GET was answered 404, so the route closes with no
    # vulnerability and the run is achieved; the public verdict above stays REVIEW.
    assert finding.collection["chain_evaluation"] == "BOLA_CASE_DENIED_IN_SCOPE"
    declared_run, decision = settle_executed_case(
        tmp_path / "declared", traffic=traffic, candidate=state.bola_candidates[0],
        worker_run_id="case-worker", intent_id="case", call_id="verify",
        arguments={
            "operation": "read", "case_id": "candidate",
            "owner_receipt_id": receipt_ids["a"], "requester_receipt_id": receipt_ids["b"],
            "transaction_ids": ["owner", "own", "cross"],
            "owner_context_id": claim.owner_context_id,
            "requester_context_id": claim.requester_context_id,
            "location": "path", "path_index": 2, "object_pointer": "/id",
        },
        finding=finding,
    )
    assert declared_run.exit_code == 0
    assert (decision["assessment"], decision["objective_outcome"]) == ("complete", "achieved")
    assert decision["coverage"]["bola"]["details"] == [["BOLA_CASE_DENIED_IN_SCOPE", 1]]


def test_browser_post_preview_cannot_be_sent_as_normal_source():
    traffic, auth, previews = TransactionStore(), AuthContextStore(), NormalRequestPreviewRegistry()
    worker, url = "browser-a", ORIGIN + "/api/documents/D1/alias"
    traffic.bind_worker(worker, "run", "normal-post")
    args = _browser_args("a", "POST", url)
    body = b'{"documentId":"D1","nickname":"temporary"}'
    with httpx.Client() as client:
        prepared = client.build_request(
            "POST", url, headers={"Authorization": "Bearer a", "Content-Type": "application/json"},
            content=body,
        )
    browser_headers = tuple(prepared.headers.multi_items())
    calls = []
    browser = browser_observe_normal_request_tool(
        traffic, auth, PolicyConfig(allowed_hosts=("bank.test",)),
        approval_ledger=NormalFlowApprovalLedger(), run_id="run",
        worker_run_id=worker, intent_id="normal-post",
        operator_review_provider=_review_normal, previews=previews,
        runner=lambda _args, _policy, _timeout, _requests, lease: (
            lease.consume("POST", args["login_url"]), lease.mark_preview(),
            BrowserObservation(
                "POST", url, browser_headers, body, None, (), b"", False, False,
                4, 1, "a",
            ),
        )[-1],
    )
    output = browser.handler(args, ToolContext(worker, "preview"))
    assert not output.is_error, output.content
    assert traffic.get(worker, "preview") is None
    sender = bola_send_normal_preview_tool(
        traffic, auth, previews, PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(), reviewer=_review_preview,
        transport=httpx.MockTransport(
            lambda request: calls.append(request) or httpx.Response(200)
        ),
        require_proxy_receipt=False,
    )
    denied = sender.handler({"preview_id": "preview"}, ToolContext(worker, "actual"))
    assert denied.is_error
    assert denied.content == "REVIEW: POST requires the separate mutating preview sender"
    assert calls == [] and traffic.get(worker, "actual") is None
