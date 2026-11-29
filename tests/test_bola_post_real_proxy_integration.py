"""The reviewed B POST bridge uses the real local proxy and durable receipts."""

from __future__ import annotations

import hashlib
import http.server
import json
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from base_harness.bola_coverage import observed_post_candidate_id
from base_harness.bola_post_gate import BolaPostGate, ExactPostGrant, prepared_request_digest
from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.normal_capture import (
    NormalRequestPreview,
    NormalRequestPreviewRegistry,
)
from base_harness.tools.builtin.bola.observed_post import (
    ObservedPostCase,
    ObservedPostRegistry,
    OperatorCrossApproval,
    OperatorPostReviewBook,
    _digest,
    bola_observed_post_case_tool,
)
from base_harness.tools.builtin.bola.preview_sender import (
    ExactStateReadGrant,
    PostPreviewSourceBundle,
    bola_send_normal_post_preview_tool,
)
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import HttpForwardProxy, TrafficStore
from base_harness.types import ToolContext


class _StateServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.value = "old"
        self.requests: list[tuple[str, str, bytes]] = []
        super().__init__(("127.0.0.1", 0), _StateHandler)


class _StateHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _StateServer

    def log_message(self, *_args):
        pass

    def _reply(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size) if size else b""
        self.server.requests.append((self.command, self.path, body))
        if self.command == "POST":
            self.server.value = json.loads(body)["nickname"]
            payload = {"ok": True}
        else:
            payload = {"accountId": "b-1", "nickname": self.server.value}
        encoded = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)

    do_GET = _reply
    do_POST = _reply


@contextmanager
def _local_state_server():
    server = _StateServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _state_hash(state):
    raw = json.dumps(state, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def test_reviewed_post_source_restore_has_real_proxy_receipts_and_detached_audit(tmp_path: Path):
    """The source is eligible only after two real proxy POSTs and final B state."""
    with _local_state_server() as upstream:
        authority = f"127.0.0.1:{upstream.server_port}"
        url = f"http://{authority}/api/accounts/b-1/alias?mode=edit"
        policy = PolicyConfig(allowed_hosts=(authority,))
        auth = AuthContextStore()
        auth.register(
            "b", origin=f"http://{authority}", headers={"Authorization": "Bearer B"},
            principal_id="B", owned_object_ids=frozenset({"b-1"}),
            delegated_object_ids=frozenset(),
        )
        # This test isolates transport/durability. The operator principal binding
        # and its reviewed /me receipt have separate contract tests.
        auth.trusted_principal_for = lambda *_args: "B"
        traffic_path = tmp_path / "traffic.sqlite3"
        review_path = tmp_path / "post-review.sqlite3"
        with TrafficStore(traffic_path) as traffic:
            store = TransactionStore(durable_sink=traffic)
            store.bind_worker("worker", "run", "intent")
            old_body = b'{"accountId":"b-1","nickname":"old"}'
            new_body = b'{"accountId":"b-1","nickname":"new"}'
            headers = {"Content-Type": "application/json"}
            setup_policy = PolicyConfig(
                allowed_hosts=(authority,),
                approvals=(Approval("setup", "http_proxy", "POST", url, max_calls=1),),
            )
            with HttpForwardProxy(
                traffic, policy=setup_policy, guard=DefaultPolicyGuard(setup_policy),
            ) as setup_proxy:
                read, send, *_ = http_tools(
                    store, ToolLimits(), auth_store=auth, proxy=setup_proxy,
                )
                inverse = send.handler(
                    {"method": "POST", "url": url, "auth_context_id": "b",
                     "headers": headers, "body": old_body.decode()},
                    ToolContext("worker", "inverse"),
                )
                baseline = read.handler(
                    {"url": url, "auth_context_id": "b"},
                    ToolContext("worker", "baseline"),
                )
                assert not inverse.is_error and not baseline.is_error
            inverse_record = store.get("worker", "inverse")
            baseline_record = store.get("worker", "baseline")
            assert inverse_record and baseline_record
            assert traffic.get(
                run_id="run", worker_run_id="worker", transaction_id="inverse"
            ) is not None
            snapshot = auth.snapshot_id("b", url)
            with httpx.Client() as client:
                prepared = client.build_request(
                    "POST", url,
                    headers=auth.inject("b", url, headers), content=new_body,
                )
            preview_headers = tuple(prepared.headers.multi_items())
            source_digest = prepared_request_digest(
                "POST", url, preview_headers, new_body,
            )
            preview = NormalRequestPreview(
                "preview", "worker", "b", snapshot, "POST", url, source_digest,
                datetime.now(UTC) + timedelta(minutes=5), preview_headers, new_body,
                "run", "intent", "account-b", "normal-flow-approval",
            )
            previews = NormalRequestPreviewRegistry()
            previews.put(preview)
            expiry = datetime.now(UTC) + timedelta(minutes=5)
            source = ExactPostGrant(
                run_id="worker", call_id="source", purpose="source", method="POST",
                url=url, body_sha256=hashlib.sha256(new_body).hexdigest(),
                request_sha256=source_digest, principal_id="B", auth_context_id="b",
                auth_snapshot_id=snapshot, source_transaction_id="", source_sha256="",
                candidate_id="candidate", selector="/accountId",
                source_side_effect_free=False, required_restore_call_id="source-restore",
                expires_at=expiry.isoformat(),
            )
            restore = ExactPostGrant(
                run_id="worker", call_id="source-restore", purpose="requester_restore",
                method="POST", url=url, body_sha256=hashlib.sha256(old_body).hexdigest(),
                request_sha256=inverse_record["execution"]["prepared_request_sha256"],
                principal_id="B", auth_context_id="b", auth_snapshot_id=snapshot,
                source_transaction_id="source", source_sha256=source_digest,
                candidate_id="candidate", selector="/accountId",
                expires_at=expiry.isoformat(),
            )
            baseline_digest = baseline_record["execution"]["prepared_request_sha256"]

            def read_grant(call_id):
                return ExactStateReadGrant(
                    "run", "worker", "account-b", "b", snapshot, call_id,
                    url, baseline_digest, expiry, True,
                )

            bundle = PostPreviewSourceBundle(
                baseline_transaction_id="baseline", identity_transaction_id="identity",
                restore_observation_transaction_id="inverse",
                baseline_state_sha256=_state_hash({"accountId": "b-1", "nickname": "old"}),
                object_pointer="/accountId", object_id="b-1", state_field="/nickname",
                mutation_field="/nickname", safe_reversible=True,
                source_grant=source, restore_grant=restore,
                post_read=read_grant("source-post"),
                final_read=read_grant("source-final"),
                source_approval_ref="reviewed-source", reviewer_digest="a" * 64,
                object_id_location="json", object_id_selector="/accountId",
            )
            book = OperatorPostReviewBook(review_path, run_id="run")
            gate = BolaPostGate([url], source_grant_reviewer=book.review_source)
            gate.set_dispatch_auditor(
                lambda grant, _channel: book.record_gate_dispatch("source", grant, gate)
            )
            reviewed_policy = PolicyConfig(
                allowed_hosts=(authority,),
                approvals=(Approval(
                    "reviewed-source-and-restore", "http_proxy", "POST", url, max_calls=2,
                ),),
            )
            with HttpForwardProxy(
                traffic, policy=reviewed_policy, guard=DefaultPolicyGuard(reviewed_policy),
                bola_post_gate=gate,
            ) as proxy:
                tool = bola_send_normal_post_preview_tool(
                    store, auth, previews, policy, ToolLimits(), bola_post_gate=gate,
                    post_review_book=book, post_bundle_provider=lambda *_: bundle,
                    trusted_principal_binder=lambda **_: True, proxy=proxy,
                )
                output = tool.handler(
                    {"preview_id": "preview", "method": "POST", "url": url},
                    ToolContext("worker", "source"),
                )
                assert not output.is_error, output.content
                assert json.loads(output.content)["source_eligible"] is True
            assert upstream.value == "old"
            assert [method for method, _, _ in upstream.requests] == [
                "POST", "GET", "POST", "GET", "POST", "GET",
            ]
            assert [body for method, _, body in upstream.requests if method == "POST"] == [
                old_body, new_body, old_body,
            ]
            for transaction_id in ("source", "source-post", "source-restore", "source-final"):
                record = store.get("worker", transaction_id)
                receipt = traffic.get(
                    run_id="run", worker_run_id="worker", transaction_id=transaction_id
                )
                assert record is not None and receipt is not None
                assert attested_capture(store, auth, "worker", record)
            assert gate.proxy_attested("worker", "source")
            assert gate.proxy_attested("worker", "source-restore")
            assert store.normal_preview_source_status("worker", "source") is True
            assert book.audit_id_for("source", "worker", "source")
        detached = tmp_path / "detached"
        detached.mkdir()
        shutil.copy2(traffic_path, detached / "traffic.sqlite3")
        shutil.copy2(review_path, detached / "post-review.sqlite3")
        with sqlite3.connect(detached / "traffic.sqlite3") as connection:
            assert connection.execute("SELECT count(*) FROM traffic_entries").fetchone()[0] >= 6
        with sqlite3.connect(detached / "post-review.sqlite3") as connection:
            count = connection.execute("SELECT count(*) FROM post_gate_dispatches").fetchone()[0]
            assert count == 2


class _DualAccountServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.states = {
            "A": {"id": "A", "value": "old", "version": 1, "audit": []},
            "B": {"id": "B", "value": "old", "version": 1, "audit": []},
        }
        self.requests: list[tuple[str, str, str, bytes]] = []
        super().__init__(("127.0.0.1", 0), _DualAccountHandler)


class _DualAccountHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _DualAccountServer

    def log_message(self, *_args):
        pass

    def _reply(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size) if size else b""
        actor = self.headers.get("Authorization", "").split()[-1]
        self.server.requests.append((actor, self.command, self.path, body))
        if self.command == "POST":
            data = json.loads(body)
            target = self.server.states[data["account_id"]]
            value = data["value"]
            if value != target["value"]:
                label = (
                    "source" if data["account_id"] == "B" and value != "old"
                    else "b-restore" if data["account_id"] == "B"
                    else "cross" if value != "old" else "a-restore"
                )
                target["value"] = value
                target["version"] += 1
                target["audit"].append(label)
            result = {"ok": True}
        elif self.path == "/me":
            result = {"principal": actor}
        else:
            result = self.server.states[self.path.rsplit("/", 1)[-1]]
        encoded = json.dumps(result, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)

    do_GET = _reply
    do_POST = _reply


@contextmanager
def _local_dual_account_server():
    server = _DualAccountServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _grant_for(
    auth: AuthContextStore, context_id: str, call_id: str, purpose: str,
    body: str, url: str, candidate_id: str, *, run_id: str, source_hash: str = "",
    required_restore_call_id: str = "", source_side_effect_free: bool = False,
    expires_at: datetime | None = None,
) -> ExactPostGrant:
    with httpx.Client() as client:
        prepared = client.build_request(
            "POST", url,
            headers=auth.inject(context_id, url, {"Content-Type": "application/json"}),
            content=body.encode(),
        )
    return ExactPostGrant(
        run_id=run_id, call_id=call_id, purpose=purpose, method="POST", url=url,
        body_sha256=hashlib.sha256(body.encode()).hexdigest(),
        request_sha256=prepared_request_digest(
            "POST", url, prepared.headers.multi_items(), prepared.content,
        ),
        principal_id="A" if context_id == "a" else "B",
        auth_context_id=context_id, auth_snapshot_id=auth.snapshot_id(context_id, url),
        source_transaction_id="" if purpose == "source" else "source",
        source_sha256=source_hash, candidate_id=candidate_id,
        selector="/account_id", required_restore_call_id=required_restore_call_id,
        source_side_effect_free=source_side_effect_free,
        expires_at=(expires_at or datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
    )


def test_full_cross_post_and_owner_restore_use_real_proxy(tmp_path: Path):
    """B and A writes have real proxy receipts and both final states are restored."""
    root, source_worker, case_worker = "root", "source-worker", "case-worker"
    with _local_dual_account_server() as upstream:
        authority = f"127.0.0.1:{upstream.server_port}"
        origin = f"http://{authority}"
        url = f"{origin}/api/accounts/alias"
        own_url, owner_url = f"{origin}/api/accounts/B", f"{origin}/api/accounts/A"
        auth = AuthContextStore()
        for context_id, principal in (("a", "A"), ("b", "B")):
            auth.register(
                context_id, origin=origin,
                headers={"Authorization": f"Bearer {principal}"},
                principal_id=principal, owned_object_ids=frozenset({principal}),
                delegated_object_ids=frozenset(),
            )
        source_body = '{"account_id":"B","value":"unique-case-value"}'
        b_restore_body = '{"account_id":"B","value":"old"}'
        cross_body = '{"account_id":"A","value":"unique-case-value"}'
        a_restore_body = '{"account_id":"A","value":"old"}'
        with httpx.Client() as client:
            prepared = client.build_request(
                "POST", url,
                headers=auth.inject("b", url, {"Content-Type": "application/json"}),
                content=source_body.encode(),
            )
        source_request_sha = prepared_request_digest(
            "POST", url, prepared.headers.multi_items(), prepared.content,
        )
        candidate_id = observed_post_candidate_id(
            url, "source", source_request_sha, "json",
            json.dumps({"pointer": "/account_id"}, sort_keys=True), "B",
        )
        traffic_path = tmp_path / "traffic.sqlite3"
        review_path = tmp_path / "post-review.sqlite3"
        with TrafficStore(traffic_path) as traffic:
            store = TransactionStore(durable_sink=traffic)
            store.bind_worker(source_worker, root, "collect")
            book = OperatorPostReviewBook(review_path, run_id=root)
            expiry = datetime.now(UTC) + timedelta(minutes=10)
            source_grant = _grant_for(
                auth, "b", "source", "source", source_body, url, candidate_id,
                run_id=source_worker, required_restore_call_id="b-restore",
                expires_at=expiry,
            )
            b_restore_grant = _grant_for(
                auth, "b", "b-restore", "requester_restore", b_restore_body,
                url, candidate_id, run_id=source_worker,
                source_hash=source_grant.request_sha256, expires_at=expiry,
            )
            book.add_source_bundle(
                source_grant, b_restore_grant, approval_ref="review-source",
                reviewer_digest="d" * 64, expires_at=expiry,
            )
            gate = BolaPostGate([url], source_grant_reviewer=book.review_source)
            gate.set_dispatch_auditor(
                lambda grant, _: book.record_gate_dispatch(
                    "source" if grant.purpose in {"source", "requester_restore"}
                    else "cross", grant, gate,
                )
            )
            proxy_policy = PolicyConfig(
                allowed_hosts=(authority,),
                approvals=(Approval("proxy", "http_proxy", "POST", url, max_calls=5),),
            )
            with HttpForwardProxy(
                traffic, policy=proxy_policy, guard=DefaultPolicyGuard(proxy_policy),
                bola_post_gate=gate,
            ) as proxy:
                read_tool, send_tool, *_ = http_tools(
                    store, ToolLimits(), auth_store=auth, proxy=proxy,
                    bola_post_gate=gate,
                )

                def read(worker, call_id, context_id, target):
                    output = read_tool.handler(
                        {"url": target, "auth_context_id": context_id},
                        ToolContext(worker, call_id),
                    )
                    assert not output.is_error, output.content
                    return store.get(worker, call_id)

                def send(worker, call_id, context_id, body):
                    output = send_tool.handler(
                        {"url": url, "method": "POST", "auth_context_id": context_id,
                         "headers": {"Content-Type": "application/json"}, "body": body},
                        ToolContext(worker, call_id),
                    )
                    assert not output.is_error, output.content
                    return store.get(worker, call_id)

                read(source_worker, "b-pre", "b", own_url)
                source_record = send(source_worker, "source", "b", source_body)
                read(source_worker, "b-post", "b", own_url)
                send(source_worker, "b-restore", "b", b_restore_body)
                read(source_worker, "b-final", "b", own_url)
                assert upstream.states["B"]["value"] == "old"
                source_hash = _digest(source_record)
                store.pin_observed_post(
                    source_worker, "source", source_sha256=source_hash,
                    b_pre_id="b-pre", b_post_id="b-post", b_restore_id="b-restore",
                    b_final_id="b-final", auth=auth, gate=gate, b_context_id="b",
                    b_object_id="B", b_object_url=own_url, b_object_pointer="/id",
                )
                store.discard(source_worker)
                store.bind_worker(case_worker, root, "verify")
                assert store.designate_pinned_observed_post(case_worker, candidate_id)
                read(case_worker, "a-me", "a", f"{origin}/me")
                read(case_worker, "b-me", "b", f"{origin}/me")
                read(case_worker, "a-get", "a", owner_url)
                read(case_worker, "b-get", "b", own_url)
                inverse_grant = _grant_for(
                    auth, "a", "a-inverse", "source", a_restore_body, url,
                    "inverse-evidence", run_id=case_worker,
                    source_side_effect_free=True, expires_at=expiry,
                )
                book.add_source_bundle(
                    inverse_grant, None, approval_ref="review-owner-inverse",
                    reviewer_digest="d" * 64, expires_at=expiry,
                )
                inverse = send(case_worker, "a-inverse", "a", a_restore_body)
                expected_final = {
                    "id": "A", "value": "old", "version": 3,
                    "audit": ["cross", "a-restore"],
                }
                case = ObservedPostCase(
                    case_id=candidate_id, run_id=case_worker,
                    source_transaction_id="source", source_sha256=source_hash,
                    owner_read_transaction_id="a-get",
                    requester_read_transaction_id="b-get",
                    owner_restore_transaction_id="a-inverse",
                    owner_restore_sha256=_digest(inverse),
                    owner_identity_transaction_id="a-me",
                    requester_identity_transaction_id="b-me",
                    owner_principal_id="A", requester_principal_id="B",
                    identity_pointer="/principal", owner_context_id="a",
                    requester_context_id="b", owner_object_id="A",
                    requester_object_id="B", object_pointer="/id",
                    version_pointer="/version", audit_pointer="/audit",
                    mutation={"location": "json", "pointer": "/account_id"},
                    cross_call_id="cross", restore_call_id="a-restore",
                    policy_evidence_ref="operator-reviewed-policy",
                    policy_complete=True, isolated_object=True,
                    unique_test_value="unique-case-value",
                    expected_final_sha256=_digest(expected_final),
                    source_b_pre_id="b-pre", source_b_post_id="b-post",
                    source_b_restore_id="b-restore", source_b_final_id="b-final",
                    source_may_change=True, requester_object_url=own_url,
                    source_worker_run_id=source_worker,
                    source_b_expected_final_sha256=_digest(upstream.states["B"]),
                    source_b_reviewed_version_hashes=tuple(
                        _digest(value) for value in (1, 2, 3)
                    ),
                    source_b_reviewed_audit_hashes=tuple(
                        _digest(value) for value in (
                            [], ["source"], ["source", "b-restore"]
                        )
                    ),
                )
                book.add_case(
                    case, approval_ref="review-case", reviewer_digest="d" * 64,
                    expires_at=expiry,
                )
                cross_grant = _grant_for(
                    auth, "b", "cross", "cross", cross_body, url, candidate_id,
                    run_id=case_worker, source_hash=source_hash, expires_at=expiry,
                )
                restore_grant = _grant_for(
                    auth, "a", "a-restore", "owner_restore", a_restore_body,
                    url, candidate_id, run_id=case_worker, source_hash=source_hash,
                    expires_at=expiry,
                )

                def review_cross(preview):
                    book.add_cross_approval(
                        OperatorCrossApproval(
                            candidate_id, preview.owner_pre_call_id,
                            preview.requester_own_call_id,
                            _digest(preview.owner_state),
                            _digest(preview.requester_state),
                            cross_grant, restore_grant, "review-cross",
                        ),
                        reviewer_digest="d" * 64, expires_at=expiry,
                    )
                    return book.review_cross(preview)

                registry = ObservedPostRegistry(
                    (), case_reviewer=book.review_case, grant_reviewer=review_cross,
                )
                registry.bind_selected_candidate(case_worker, candidate_id)
                case_policy = PolicyConfig(
                    allowed_hosts=(authority,),
                    approvals=(Approval("case", "http_send", "POST", url, max_calls=2),),
                )
                case_tool = bola_observed_post_case_tool(
                    registry, store, auth, ToolLimits(),
                    DefaultPolicyGuard(case_policy), gate, proxy=proxy,
                )
                output = case_tool.handler(
                    {"case_id": candidate_id},
                    ToolContext(case_worker, "case", frozenset(store.ids(case_worker))),
                )
                payload = json.loads(output.content)
                assert payload["status"] == "FAIL", payload
                assert payload["manual_recovery_required"] is False
                assert upstream.states["A"] == expected_final
                assert upstream.states["B"]["value"] == "old"
                ids = payload["transaction_ids"]
                assert "cross" in ids and "a-restore" in ids
                for tx_id in ids:
                    record = store.get(case_worker, tx_id)
                    assert record is not None
                    assert attested_capture(store, auth, case_worker, record)
                cross_raw = store.raw_request_body(case_worker, "cross")
                assert cross_raw == cross_body.encode()
                assert source_body.encode().replace(b'"B"', b'"A"') == cross_raw
                for worker, tx_id in (
                    (source_worker, "source"), (source_worker, "b-restore"),
                    (case_worker, "cross"), (case_worker, "a-restore"),
                ):
                    receipt = traffic.get(
                        run_id=root, worker_run_id=worker, transaction_id=tx_id
                    )
                    assert receipt is not None
                    assert gate.proxy_attested(worker, tx_id)
                assert len([item for item in upstream.requests if item[1] == "POST"]) == 5
        detached = tmp_path / "detached"
        detached.mkdir()
        shutil.copy2(traffic_path, detached / "traffic.sqlite3")
        shutil.copy2(review_path, detached / "post-review.sqlite3")
        with sqlite3.connect(detached / "traffic.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM traffic_entries").fetchone()[0] >= 18
        with sqlite3.connect(detached / "post-review.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM post_gate_dispatches").fetchone()[0] == 5
