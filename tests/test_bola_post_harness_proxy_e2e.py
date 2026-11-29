"""The app approval gate, reviewed POST sender and existing proxy work together."""

from __future__ import annotations

import hashlib
import http.server
import json
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import httpx

import base_harness.app as app_module
from base_harness.app import NAME, Harness
from base_harness.bola_post_gate import ExactPostGrant, prepared_request_digest
from base_harness.config import Approval, HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.builtin.bola.normal_capture import (
    NormalFlowApprovalLedger,
    NormalRequestPreview,
    NormalRequestPreviewRegistry,
)
from base_harness.tools.builtin.bola.observed_post import OperatorPostReviewBook
from base_harness.tools.builtin.bola.preview_sender import (
    ExactStateReadGrant,
    PostPreviewSourceBundle,
)
from base_harness.tools.builtin.bola.provenance import attested_capture
from base_harness.tools.builtin.common.http import http_tools
from base_harness.traffic import HttpForwardProxy, TrafficStore
from base_harness.types import ObjectiveSpec, ToolCall, ToolContext, ToolStatus


def _approve(engine, requests, mapping=None):
    reviewed = engine._permission_gate(requests, mapping)
    if hasattr(reviewed, "grant"):
        reviewed.grant()
        return True
    return reviewed


class _AccountServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.nickname = "old"
        self.calls = []
        super().__init__(("127.0.0.1", 0), _AccountHandler)


class _AccountHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _AccountServer

    def log_message(self, *_args):
        pass

    def _respond(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        self.server.calls.append((self.command, self.path, body))
        if self.command == "POST":
            self.server.nickname = json.loads(body)["nickname"]
            payload = {"ok": True}
        else:
            payload = {"accountId": "B2", "nickname": self.server.nickname}
        data = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    do_GET = _respond
    do_POST = _respond


@contextmanager
def _account_server():
    server = _AccountServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _state_digest(state):
    return hashlib.sha256(json.dumps(
        state, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode()).hexdigest()


def test_app_permission_then_post_preview_uses_real_proxy_and_restores(tmp_path, monkeypatch):
    """A one-use app approval creates exactly two proxy POSTs with durable evidence."""
    with _account_server() as upstream:
        authority = f"127.0.0.1:{upstream.server_port}"
        origin = f"http://{authority}"
        url = origin + "/api/accounts/B2/alias?mode=edit"
        run_dir = tmp_path / "run"
        run_dir.mkdir()
        captured = {}
        real_registry = NormalRequestPreviewRegistry

        def previews_factory():
            captured["previews"] = real_registry()
            return captured["previews"]

        monkeypatch.setattr(app_module, "NormalRequestPreviewRegistry", previews_factory)

        def book_factory(path, run_id):
            captured["book"] = OperatorPostReviewBook(
                path / "post_reviews.sqlite3", run_id=run_id,
            )
            return captured["book"]

        def bundle_factory(_path, _run_id, store, auth, _book):
            captured["store"], captured["auth"] = store, auth
            return lambda _preview, _transaction_id: captured.get("bundle")

        harness = Harness(
            HarnessConfig(
                capture_model_exchanges=False,
                policy=PolicyConfig(allowed_hosts=(authority,)),
            ),
            model=ScriptedClient([]), use_http_proxy=True,
            operator_normal_flow_approval_provider=lambda _path, _run_id: (
                NormalFlowApprovalLedger(), lambda **_kwargs: (),
            ),
            operator_post_review_provider=book_factory,
            operator_trusted_principal_binder=lambda *_args: (
                lambda **_kwargs: True
            ),
            operator_post_preview_bundle_provider=bundle_factory,
        )
        engine = harness._build_engine(
            ObjectiveSpec("local BOLA POST integration"), run_dir,
            planner_model=None, revalidator=None, exporter=None,
            permission_reviewer=lambda _approvals: True,
        )
        store, auth = captured["store"], captured["auth"]
        worker = "worker"
        store.bind_worker(worker, run_dir.name, "bola-intent")
        auth.register(
            "ctx-b", origin=origin, headers={"Authorization": "Bearer B"},
            principal_id="B", owned_object_ids=frozenset({"B2"}),
            delegated_object_ids=frozenset(),
        )
        auth.trusted_principal_for = lambda *_args: "B"
        old_body = b'{"accountId":"B2","nickname":"old"}'
        new_body = b'{"accountId":"B2","nickname":"new"}'
        headers = {"Content-Type": "application/json"}
        setup_policy = PolicyConfig(
            allowed_hosts=(authority,),
            approvals=(Approval("setup", "http_proxy", "POST", url, max_calls=1),),
        )
        with TrafficStore(run_dir / NAME) as setup_traffic:
            store.set_durable_sink(setup_traffic)
            with HttpForwardProxy(
                setup_traffic, policy=setup_policy, guard=DefaultPolicyGuard(setup_policy),
            ) as setup_proxy:
                read, send, *_ = http_tools(
                    store, harness._config.tools, auth_store=auth, proxy=setup_proxy,
                )
                inverse = send.handler(
                    {"method": "POST", "url": url, "auth_context_id": "ctx-b",
                     "headers": headers, "body": old_body.decode()},
                    ToolContext(worker, "inverse"),
                )
                baseline = read.handler(
                    {"url": url, "auth_context_id": "ctx-b"},
                    ToolContext(worker, "baseline"),
                )
                assert not inverse.is_error and not baseline.is_error
            store.set_durable_sink(None)
        inverse_record = store.get(worker, "inverse")
        baseline_record = store.get(worker, "baseline")
        assert inverse_record and baseline_record
        snapshot = auth.snapshot_id("ctx-b", url)
        with httpx.Client() as client:
            prepared = client.build_request(
                "POST", url, headers=auth.inject("ctx-b", url, headers),
                content=new_body,
            )
        prepared_headers = tuple(prepared.headers.multi_items())
        request_digest = prepared_request_digest("POST", url, prepared_headers, new_body)
        expiry = datetime.now(UTC) + timedelta(minutes=5)
        captured["previews"].put(NormalRequestPreview(
            "preview", worker, "ctx-b", snapshot, "POST", url,
            request_digest, expiry, prepared_headers, new_body,
            run_dir.name, "bola-intent", "account-b", "normal-flow-approval",
        ))
        source_grant = ExactPostGrant(
            run_id=worker, call_id="source", purpose="source", method="POST",
            url=url, body_sha256=hashlib.sha256(new_body).hexdigest(),
            request_sha256=request_digest, principal_id="B", auth_context_id="ctx-b",
            auth_snapshot_id=snapshot, source_transaction_id="", source_sha256="",
            candidate_id="candidate", selector="/accountId",
            source_side_effect_free=False, required_restore_call_id="source-restore",
            expires_at=expiry.isoformat(),
        )
        restore_grant = ExactPostGrant(
            run_id=worker, call_id="source-restore", purpose="requester_restore",
            method="POST", url=url,
            body_sha256=hashlib.sha256(old_body).hexdigest(),
            request_sha256=inverse_record["execution"]["prepared_request_sha256"],
            principal_id="B", auth_context_id="ctx-b", auth_snapshot_id=snapshot,
            source_transaction_id="source", source_sha256=request_digest,
            candidate_id="candidate", selector="/accountId",
            expires_at=expiry.isoformat(),
        )
        def read_grant(call_id):
            return ExactStateReadGrant(
                run_dir.name, worker, "account-b", "ctx-b", snapshot, call_id,
                url, baseline_record["execution"]["prepared_request_sha256"],
                expiry, True,
            )
        captured["bundle"] = PostPreviewSourceBundle(
            baseline_transaction_id="baseline", identity_transaction_id="identity",
            restore_observation_transaction_id="inverse",
            baseline_state_sha256=_state_digest({"accountId": "B2", "nickname": "old"}),
            object_pointer="/accountId", object_id="B2", state_field="/nickname",
            mutation_field="/nickname", safe_reversible=True,
            source_grant=source_grant, restore_grant=restore_grant,
            post_read=read_grant("source-post"),
            final_read=read_grant("source-final"),
            source_approval_ref="reviewed-source", reviewer_digest="a" * 64,
            object_id_location="json", object_id_selector="/accountId",
        )
        close = engine._on_open_resources()
        try:
            receipt = store.traffic_store.get(
                run_id=run_dir.name, worker_run_id=worker, transaction_id="inverse"
            )
            assert receipt is not None, (store.get_worker_binding(worker), store.traffic_store)
            assert receipt.record["execution"].get("proxy_request_sha256") == inverse_record[
                "execution"
            ]["prepared_request_sha256"], receipt.record["execution"]
            assert attested_capture(store, auth, worker, inverse_record)
            assert attested_capture(store, auth, worker, baseline_record)
            request = ToolCall(
                "source", "bola_send_normal_post_preview",
                {"preview_id": "preview", "method": "POST", "url": url},
            )
            context = ToolContext(worker, "source")
            assert engine._worker._executor.execute(request, context).status is ToolStatus.BLOCKED
            assert _approve(engine, ({
                "tool": "bola_send_normal_post_preview", "method": "POST",
                "url": url, "max_calls": 1,
            },)) is True
            result = engine._worker._executor.execute(request, context)
            assert result.status is ToolStatus.OK, result.content
            assert json.loads(result.content)["source_eligible"] is True
            assert engine._worker._executor.execute(request, context).status is ToolStatus.BLOCKED
            assert upstream.nickname == "old"
            assert [method for method, _, _ in upstream.calls] == [
                "POST", "GET", "POST", "GET", "POST", "GET",
            ]
            assert [body for method, _, body in upstream.calls if method == "POST"] == [
                old_body, new_body, old_body,
            ]
        finally:
            close()
        detached = tmp_path / "detached"
        detached.mkdir()
        shutil.copy2(run_dir / NAME, detached / NAME)
        shutil.copy2(run_dir / "post_reviews.sqlite3", detached / "post_reviews.sqlite3")
        with sqlite3.connect(detached / NAME) as connection:
            assert connection.execute("SELECT count(*) FROM traffic_entries").fetchone()[0] >= 6
        with sqlite3.connect(detached / "post_reviews.sqlite3") as connection:
            assert connection.execute(
                "SELECT count(*) FROM post_gate_dispatches"
            ).fetchone()[0] == 2
