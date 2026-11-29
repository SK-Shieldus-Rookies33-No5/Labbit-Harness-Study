"""A private browser lead becomes evidence only after a reviewed common HTTP send."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest

from base_harness.bola_post_gate import BolaPostGate, ExactPostGrant, prepared_request_digest
from base_harness.config import PolicyConfig, ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.bola.normal_capture import (
    NormalRequestPreview,
    NormalRequestPreviewRegistry,
)
from base_harness.tools.builtin.bola.observed_post import OperatorPostReviewBook
from base_harness.tools.builtin.bola.preview_sender import (
    ExactPreviewReadGrant,
    ExactStateReadGrant,
    PostPreviewSourceBundle,
    _selected_object_id,
    bola_send_normal_post_preview_tool,
    bola_send_normal_preview_tool,
)
from base_harness.tools.builtin.bola.replay import bola_replay_plan_tool
from base_harness.tools.builtin.common import http as common_http
from base_harness.tools.builtin.common.http import send_private_post_bytes
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

URL = "https://bank.test/api/accounts/a-1?view=full"


@pytest.mark.parametrize(
    ("location", "selector", "url", "body", "expected"),
    [
        ("path", "2", URL, b"", "a-1"),
        ("query", "accountId#0", "https://bank.test/api?accountId=a-1", b"", "a-1"),
        ("form", "accountId#0", URL, b"accountId=a-1&nickname=new", "a-1"),
        ("json", "/account/id", URL, b'{"account":{"id":"a-1"}}', "a-1"),
        ("query", "accountId#0", "https://bank.test/api?accountId=a-1&accountId=b-2", b"", None),
        ("form", "accountId#0", URL, b"accountId=a-1&accountId=b-2", None),
        ("json", "/accountId", URL, b'{"accountId":"a-1","accountId":"b-2"}', None),
        ("json", "/wrong", URL, b'{"accountId":"a-1"}', None),
    ],
)
def test_reviewed_object_id_selector_is_exact_and_unambiguous(
    location, selector, url, body, expected
):
    assert _selected_object_id(location, selector, url, body) == expected


def _setup(method: str = "GET"):
    store, auth, previews = TransactionStore(), AuthContextStore(), NormalRequestPreviewRegistry()
    store.bind_worker("worker", "run", "intent")
    auth.register("ctx", origin="https://bank.test", headers={"Authorization": "Bearer secret"})
    with httpx.Client() as client:
        request = client.build_request("GET", URL, headers={"Authorization": "Bearer secret"})
    headers = tuple(request.headers.multi_items())
    body = b"" if method == "GET" else b'{"accountId":"a-1","nickname":"new"}'
    digest = prepared_request_digest(method, URL, headers, body)
    preview = NormalRequestPreview(
        "preview",
        "worker",
        "ctx",
        auth.snapshot_id("ctx", URL),
        method,
        URL,
        digest,
        datetime.now(UTC) + timedelta(minutes=5),
        headers,
        body,
        "run",
        "intent",
        "account-a",
        "approval",
    )
    previews.put(preview)
    return store, auth, previews, preview


def _grant(preview: NormalRequestPreview, transaction_id: str) -> ExactPreviewReadGrant:
    return ExactPreviewReadGrant(
        preview.run_id,
        preview.worker_run_id,
        preview.intent_id,
        preview.account_id,
        preview.approval_ref,
        preview.preview_id,
        transaction_id,
        "GET",
        preview.url,
        preview.auth_context_id,
        preview.auth_snapshot_id,
        preview.request_sha256,
        datetime.now(UTC) + timedelta(minutes=1),
        True,
    )


def test_reviewed_exact_get_is_sent_once_and_recorded_as_actual_source():
    store, auth, previews, preview = _setup()
    calls: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"accountId": "a-1"})

    tool = bola_send_normal_preview_tool(
        store,
        auth,
        previews,
        PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(),
        reviewer=_grant,
        transport=httpx.MockTransport(respond),
        require_proxy_receipt=False,
    )
    output = tool.handler({"preview_id": "preview"}, ToolContext("worker", "source-1"))
    assert not output.is_error, output.content
    assert json.loads(output.content)["source_kind"] == "observed_normal_request"
    assert len(calls) == 1
    record = store.get("worker", "source-1")
    assert record is not None
    assert record["execution"]["prepared_request_sha256"] == preview.request_sha256
    assert record["response"]["status"] == 200
    assert tool.handler({"preview_id": "preview"}, ToolContext("worker", "source-2")).is_error
    assert len(calls) == 1
    assert "secret" not in output.content


def test_post_and_unknown_previews_fail_closed_without_any_send():
    store, auth, previews, _ = _setup("POST")
    calls: list[httpx.Request] = []
    transport = httpx.MockTransport(lambda request: calls.append(request) or httpx.Response(200))
    tool = bola_send_normal_preview_tool(
        store,
        auth,
        previews,
        PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(),
        reviewer=_grant,
        transport=transport,
        require_proxy_receipt=False,
    )
    assert tool.handler({"preview_id": "preview"}, ToolContext("worker", "source")).is_error
    assert tool.handler({"preview_id": "missing"}, ToolContext("worker", "unknown")).is_error
    assert calls == []
    assert store.get("worker", "source") is None


def test_snapshot_or_grant_mismatch_never_reaches_sender():
    for broken in ("snapshot", "grant", "digest", "worker", "expired"):
        store, auth, previews, preview = _setup()
        if broken == "snapshot":
            auth.invalidate("ctx")
        if broken == "digest":
            previews._items["preview"] = replace(
                preview, request_sha256=hashlib.sha256(b"other").hexdigest()
            )
        if broken == "expired":
            previews._items["preview"] = replace(
                preview, expires_at=datetime.now(UTC) - timedelta(seconds=1)
            )
        calls: list[httpx.Request] = []
        tool = bola_send_normal_preview_tool(
            store,
            auth,
            previews,
            PolicyConfig(allowed_hosts=("bank.test",)),
            ToolLimits(),
            reviewer=(
                (lambda p, tx: replace(_grant(p, tx), account_id="other"))
                if broken == "grant"
                else _grant
            ),
            transport=httpx.MockTransport(
                lambda request, calls=calls: calls.append(request) or httpx.Response(200)
            ),
            require_proxy_receipt=False,
        )
        worker = "other-worker" if broken == "worker" else "worker"
        assert tool.handler({"preview_id": "preview"}, ToolContext(worker, "source")).is_error
        assert calls == []


def test_review_capture_cannot_be_replayed_or_promoted_without_proxy_attestation():
    store, auth, previews, _ = _setup()
    calls: list[httpx.Request] = []
    tool = bola_send_normal_preview_tool(
        store,
        auth,
        previews,
        PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(),
        reviewer=_grant,
        transport=httpx.MockTransport(
            lambda request: calls.append(request) or httpx.Response(200, json={"accountId": "a-1"})
        ),
    )
    output = tool.handler({"preview_id": "preview"}, ToolContext("worker", "review-tx"))
    assert output.is_error
    assert json.loads(output.content)["source_eligible"] is False
    assert len(calls) == 1
    assert store.normal_preview_source_status("worker", "review-tx") is False
    replay = bola_replay_plan_tool(store, auth)
    replay_result = replay.handler(
        {
            "base_transaction_id": "review-tx",
            "auth_context_id": "ctx",
            "location": "path",
            "path_index": 2,
            "original_value": "a-1",
            "replacement": "b-1",
        },
        ToolContext("worker", "replay", frozenset({"review-tx"})),
    )
    assert replay_result.is_error


def test_budget_denial_releases_preview_and_keeps_failed_transaction_ineligible():
    store, auth, previews, _ = _setup()
    calls: list[httpx.Request] = []
    tool = bola_send_normal_preview_tool(
        store,
        auth,
        previews,
        PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(),
        reviewer=_grant,
        transport=httpx.MockTransport(lambda request: calls.append(request) or httpx.Response(200)),
        network_budget=NetworkRequestBudget(0),
        require_proxy_receipt=False,
    )
    assert tool.handler({"preview_id": "preview"}, ToolContext("worker", "denied-1")).is_error
    assert calls == []
    assert store.normal_preview_source_status("worker", "denied-1") is False
    assert previews.reserve("worker", "preview") is not None
    previews.finish("preview", sent_or_uncertain=False)


def test_common_sender_busy_pre_dispatch_releases_preview_without_transaction():
    store, auth, previews, _ = _setup()
    calls: list[httpx.Request] = []
    tool = bola_send_normal_preview_tool(
        store,
        auth,
        previews,
        PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(),
        reviewer=_grant,
        transport=httpx.MockTransport(lambda request: calls.append(request) or httpx.Response(200)),
        require_proxy_receipt=False,
    )
    key = (store, "worker", "busy-tx")
    with common_http._active_lock:
        common_http._active_calls.add(key)
    try:
        result = tool.handler({"preview_id": "preview"}, ToolContext("worker", "busy-tx"))
    finally:
        with common_http._active_lock:
            common_http._active_calls.discard(key)
    assert result.is_error
    assert calls == []
    assert store.get("worker", "busy-tx") is None
    assert store.normal_preview_source_status("worker", "busy-tx") is False
    assert previews.reserve("worker", "preview") is not None
    previews.finish("preview", sent_or_uncertain=False)


def test_forged_proxy_source_label_without_matching_request_receipt_is_review():
    class ForgedSink:
        def __init__(self):
            self.ingress = None

        def get(self, **_):
            return self.ingress

        def append(self, **kwargs):
            record = kwargs["record"]
            self.ingress = SimpleNamespace(
                source="proxy",
                method="POST",
                url=record["request"]["url"],
                record={
                    "execution": {
                        "upstream_dispatched": True,
                        "proxy_request_sha256": record["execution"]["prepared_request_sha256"],
                    }
                },
            )

    store, auth, previews, _ = _setup()
    store.set_durable_sink(ForgedSink())
    tool = bola_send_normal_preview_tool(
        store,
        auth,
        previews,
        PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(),
        reviewer=_grant,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"accountId": "a-1"})),
    )
    output = tool.handler({"preview_id": "preview"}, ToolContext("worker", "forged-tx"))
    assert output.is_error
    assert json.loads(output.content)["source_eligible"] is False
    assert store.normal_preview_source_status("worker", "forged-tx") is False


def test_matching_proxy_receipt_promotes_the_same_transaction():
    class ProxySink:
        def __init__(self):
            self.ingress = None

        def get(self, **_):
            return self.ingress

        def append(self, **kwargs):
            record = kwargs["record"]
            self.ingress = SimpleNamespace(
                source="proxy",
                method="GET",
                url=record["request"]["url"],
                record={
                    "execution": {
                        "upstream_dispatched": True,
                        "proxy_request_sha256": record["execution"]["prepared_request_sha256"],
                    }
                },
            )

    store, auth, previews, _ = _setup()
    store.set_durable_sink(ProxySink())
    tool = bola_send_normal_preview_tool(
        store,
        auth,
        previews,
        PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(),
        reviewer=_grant,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"accountId": "a-1"})),
    )
    output = tool.handler({"preview_id": "preview"}, ToolContext("worker", "source-tx"))
    assert not output.is_error, output.content
    assert store.normal_preview_source_status("worker", "source-tx") is True


@pytest.mark.parametrize(
    "broken",
    [
        None,
        "missing_baseline",
        "missing_state_pointer",
        "missing_inverse",
        "snapshot",
        "no_binder",
        "source_timeout",
        "source_timeout_changed",
        "source_timeout_restore_failure",
        "source_receipt_missing",
        "wrong_selector",
        "source_object_mismatch",
        "post_wrong_object",
        "post_wrong_value",
        "occupied_restore_record",
        "occupied_post_reference",
        "occupied_final_preview",
    ],
)
def test_post_preview_source_and_b_restore_are_exact_and_one_use(tmp_path, broken):
    class ProxySink:
        def __init__(self):
            self.items = {}

        def get(self, *, run_id, worker_run_id, transaction_id):
            return self.items.get((run_id, worker_run_id, transaction_id))

        def append(self, *, run_id, worker_run_id, record, **_):
            if broken == "source_receipt_missing" and record["transaction_id"] == "source":
                return
            self.items[(run_id, worker_run_id, record["transaction_id"])] = SimpleNamespace(
                source="proxy",
                method=record["request"]["method"],
                url=record["request"]["url"],
                record={
                    "execution": {
                        "upstream_dispatched": True,
                        "proxy_request_sha256": record["execution"]["prepared_request_sha256"],
                    }
                },
            )

    store, auth, previews, preview = _setup("POST")
    if broken == "source_object_mismatch":
        other_body = b'{"accountId":"b-2","nickname":"new"}'
        preview = replace(
            preview,
            raw_body=other_body,
            request_sha256=prepared_request_digest(
                "POST", URL, preview.headers, other_body
            ),
        )
        previews = NormalRequestPreviewRegistry()
        previews.put(preview)
    auth._get("ctx").principal_id = "B"  # trusted binder is separately tested
    auth.trusted_principal_for = lambda *_: "B"
    sink = ProxySink()
    store.set_durable_sink(sink)
    snapshot = preview.auth_snapshot_id
    restore_raw = b'{"accountId":"a-1","nickname":"old"}'
    with httpx.Client() as client:
        read_req = client.build_request("GET", URL, headers={"Authorization": "Bearer secret"})
        restore_req = client.build_request(
            "POST", URL, headers={"Authorization": "Bearer secret"}, content=restore_raw
        )
    read_hash = prepared_request_digest(
        "GET", URL, read_req.headers.multi_items(), read_req.content
    )
    restore_hash = prepared_request_digest(
        "POST", URL, restore_req.headers.multi_items(), restore_req.content
    )

    def seed(tx, method, request, body, state):
        record = {
            "transaction_id": tx,
            "run_id": "worker",
            "request": {
                "method": method,
                "url": URL,
                "auth_context_id": "ctx",
                "headers": [{"name": n, "value": v} for n, v in request.headers.items()],
                "body": {"state": "captured", "text": body.decode(), "truncated": False},
            },
            "response": {
                "status": 200,
                "headers": [],
                "body": {"state": "captured", "text": json.dumps(state), "truncated": False},
            },
            "execution": {
                "sent_at": datetime.now(UTC).isoformat(),
                "error": None,
                "timeout": False,
                "redirects": [],
                "prepared_request_sha256": prepared_request_digest(
                    method, URL, request.headers.multi_items(), request.content
                ),
                "auth_snapshot_id": snapshot,
            },
        }
        store.add("worker", record, raw_request_body=body)

    old = {"accountId": "a-1", "nickname": "old"}
    seed("inverse-observed", "POST", restore_req, restore_raw, old)
    seed("baseline", "GET", read_req, b"", old)
    if broken == "occupied_restore_record":
        seed("source-restore", "POST", restore_req, restore_raw, old)
    elif broken == "occupied_post_reference":
        store._references.setdefault("worker", {})["source-post"] = {
            "transaction_id": "source-post"
        }
    elif broken == "occupied_final_preview":
        store.register_normal_preview_attempt("worker", "source-final", "a" * 64)
    expiry = datetime.now(UTC) + timedelta(minutes=5)
    source = ExactPostGrant(
        run_id="worker",
        call_id="source",
        purpose="source",
        method="POST",
        url=URL,
        body_sha256=hashlib.sha256(preview.raw_body).hexdigest(),
        request_sha256=preview.request_sha256,
        principal_id="B",
        auth_context_id="ctx",
        auth_snapshot_id=snapshot,
        source_transaction_id="",
        source_sha256="",
        candidate_id="candidate",
        selector="/accountId",
        required_restore_call_id="source-restore",
        expires_at=expiry.isoformat(),
    )
    restore = ExactPostGrant(
        run_id="worker",
        call_id="source-restore",
        purpose="requester_restore",
        method="POST",
        url=URL,
        body_sha256=hashlib.sha256(restore_raw).hexdigest(),
        request_sha256=restore_hash,
        principal_id="B",
        auth_context_id="ctx",
        auth_snapshot_id=snapshot,
        source_transaction_id="source",
        source_sha256=preview.request_sha256,
        candidate_id="candidate",
        selector="/accountId",
        expires_at=expiry.isoformat(),
    )
    book = OperatorPostReviewBook(tmp_path / "post.sqlite3", run_id="run")
    gate = BolaPostGate([URL], source_grant_reviewer=book.review_source)
    gate.set_dispatch_auditor(lambda grant, _: book.record_gate_dispatch("source", grant, gate))

    def read_grant(tx):
        return ExactStateReadGrant(
            "run", "worker", "account-a", "ctx", snapshot, tx, URL, read_hash, expiry, True
        )

    bundle = PostPreviewSourceBundle(
        baseline_transaction_id="baseline",
        identity_transaction_id="identity",
        restore_observation_transaction_id="inverse-observed",
        baseline_state_sha256=hashlib.sha256(
            json.dumps(old, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        ).hexdigest(),
        object_pointer="/accountId",
        object_id="a-1",
        state_field="/nickname",
        mutation_field="/nickname",
        safe_reversible=True,
        source_grant=source,
        restore_grant=restore,
        post_read=read_grant("source-post"),
        final_read=read_grant("source-final"),
        source_approval_ref="operator",
        reviewer_digest="a" * 64,
        object_id_location="json",
        object_id_selector="/accountId",
    )
    if broken == "missing_baseline":
        bundle = replace(bundle, baseline_transaction_id="missing")
    elif broken == "missing_state_pointer":
        bundle = replace(bundle, state_field="/does_not_exist")
    elif broken == "missing_inverse":
        bundle = replace(bundle, restore_observation_transaction_id="missing")
    elif broken == "snapshot":
        bundle = replace(bundle, source_grant=replace(source, auth_snapshot_id="wrong"))
    elif broken == "wrong_selector":
        bundle = replace(bundle, object_id_selector="/unrelated")
    state = dict(old)
    sent = []

    def respond(request):
        sent.append((request.method, bytes(request.content)))
        if broken == "source_timeout" and request.method == "POST":
            raise httpx.ReadTimeout("uncertain source dispatch")
        if request.method == "POST":
            call_id = "source" if b'"new"' in request.content else "source-restore"
            digest = prepared_request_digest(
                "POST", URL, request.headers.multi_items(), request.content
            )
            assert gate.check(
                channel="proxy",
                run_id="worker",
                call_id=call_id,
                method="POST",
                url=URL,
                headers=request.headers.multi_items(),
                body=request.content,
                reserve_proxy=True,
            )
            gate.attest_proxy_dispatch("worker", call_id, digest)
            if broken == "source_timeout_restore_failure" and call_id == "source-restore":
                raise httpx.ReadTimeout("uncertain restore dispatch")
            state["nickname"] = "new" if call_id == "source" else "old"
            if broken in {"source_timeout_changed", "source_timeout_restore_failure"} and (
                call_id == "source"
            ):
                raise httpx.ReadTimeout("source response lost after state changed")
            return httpx.Response(200, json={"ok": True})
        observed = dict(state)
        if state["nickname"] == "new" and broken == "post_wrong_object":
            observed["accountId"] = "someone-else"
        if state["nickname"] == "new" and broken == "post_wrong_value":
            observed["nickname"] = "old"
        return httpx.Response(200, json=observed)

    tool = bola_send_normal_post_preview_tool(
        store,
        auth,
        previews,
        PolicyConfig(allowed_hosts=("bank.test",)),
        ToolLimits(),
        transport=httpx.MockTransport(respond),
        bola_post_gate=gate,
        post_review_book=book,
        post_bundle_provider=lambda *_: bundle,
        trusted_principal_binder=None if broken == "no_binder" else lambda **_: True,
    )
    assert tool.mutating is True and tool.url_params == ("url",)
    output = tool.handler(
        {"preview_id": "preview", "method": "POST", "url": URL},
        ToolContext("worker", "source"),
    )
    if broken == "source_timeout":
        assert output.is_error
        assert json.loads(output.content)["manual_recovery_required"] is True
        assert [method for method, _ in sent] == ["POST", "GET", "POST"]
        assert store.normal_preview_source_status("worker", "source") is False
        assert tool.handler(
            {"preview_id": "preview", "method": "POST", "url": URL},
            ToolContext("worker", "again"),
        ).is_error
        return
    if broken in {"source_timeout_changed", "source_receipt_missing"}:
        result = json.loads(output.content)
        assert output.is_error and result["assessment"] == "REVIEW"
        assert result["manual_recovery_required"] is False
        assert [method for method, _ in sent] == ["POST", "GET", "POST", "GET"]
        assert state == old
        assert store.normal_preview_source_status("worker", "source") is False
        return
    if broken == "source_timeout_restore_failure":
        result = json.loads(output.content)
        assert output.is_error and result["assessment"] == "REVIEW"
        assert result["manual_recovery_required"] is True
        assert [method for method, _ in sent] == ["POST", "GET", "POST"]
        assert state["nickname"] == "new"
        assert store.normal_preview_source_status("worker", "source") is False
        return
    if broken in {"post_wrong_object", "post_wrong_value"}:
        assert output.is_error
        assert json.loads(output.content)["source_eligible"] is False
        assert [method for method, _ in sent] == ["POST", "GET", "POST", "GET"]
        assert state == old
        assert store.normal_preview_source_status("worker", "source") is False
        return
    if broken is not None:
        assert output.is_error
        result = json.loads(output.content)
        assert result["source_eligible"] is False
        if broken == "missing_state_pointer":
            assert result["assessment"] == "REVIEW"
            assert "baseline" in result["reason"]
        assert sent == []
        assert store.get("worker", "source") is None
        assert book.audit_id_for("source", "worker", "source") == ""
        return
    assert not output.is_error, output.content
    assert json.loads(output.content)["source_eligible"] is True
    assert [method for method, _ in sent] == ["POST", "GET", "POST", "GET"]
    assert [body for method, body in sent if method == "POST"] == [preview.raw_body, restore_raw]
    assert state == old
    assert store.normal_preview_source_status("worker", "source") is True
    assert tool.handler(
        {"preview_id": "preview", "method": "POST", "url": URL},
        ToolContext("worker", "again"),
    ).is_error


def test_private_binary_post_body_is_rejected_before_budget_and_network():
    store, auth, _, _ = _setup("POST")
    budget = NetworkRequestBudget(1)
    calls = []
    output = send_private_post_bytes(
        store=store,
        limits=ToolLimits(),
        auth_store=auth,
        bola_post_gate=BolaPostGate([URL]),
        context=ToolContext("worker", "binary"),
        auth_context_id="ctx",
        url=URL,
        headers={},
        raw_body=b"\xff",
        network_budget=budget,
        transport=httpx.MockTransport(lambda request: calls.append(request) or httpx.Response(200)),
    )
    assert output.is_error
    assert budget.used == 0
    assert calls == []
    assert store.get("worker", "binary") is None
