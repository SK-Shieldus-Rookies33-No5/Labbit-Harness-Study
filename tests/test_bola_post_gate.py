"""Exact observed-POST grants must be enforced at the prepared HTTP boundary."""

import hashlib
from dataclasses import replace

import httpx
import pytest

from base_harness.bola_post_gate import BolaPostGate, ExactPostGrant, prepared_request_digest
from base_harness.config import ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def _grant(auth, body, url, *, call_id="cross"):
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
        request = client.build_request(
            "POST", url, headers=auth.inject("b", url, {"Content-Type": "application/json"}),
            content=body,
        )
    return ExactPostGrant(
        run_id="run", call_id=call_id, purpose="cross", method="POST", url=url,
        body_sha256=hashlib.sha256(body.encode()).hexdigest(),
        request_sha256=prepared_request_digest(
            request.method, str(request.url), request.headers.multi_items(), request.content,
        ),
        principal_id="B", auth_context_id="b", auth_snapshot_id=auth.snapshot_id("b", url),
        source_transaction_id="source", source_sha256="f" * 64,
        candidate_id="candidate", selector="/account_id",
    )


def test_http_send_denies_ungranted_and_changed_post_before_dispatch():
    url = "https://site.test/accounts?view=one"
    body = '{"account_id":"A","note":"unique"}'
    sent = []
    auth = AuthContextStore()
    auth.register(
        "b", origin="https://site.test", headers={"Authorization": "Bearer b"}, principal_id="B"
    )
    gate = BolaPostGate([url], [_grant(auth, body, url)])

    tools = {tool.name: tool for tool in http_tools(
        TransactionStore(), ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda req: (sent.append(req), httpx.Response(200))[1]),
        bola_post_gate=gate,
    )}
    base = {"url": url, "method": "POST", "auth_context_id": "b",
            "headers": {"Content-Type": "application/json"}, "body": body}
    send = tools["http_send"].handler
    assert send(base, ToolContext("run", "ungranted")).is_error
    assert send(
        {**base, "url": url.replace("one", "two")}, ToolContext("run", "query_change")
    ).is_error
    assert not gate.check(
        channel="tool", run_id="run", call_id="cross", method="POST", url=url,
        headers={"Content-Type": "application/json"}.items(), body=(body + " ").encode(),
        auth_context_id="b", auth_snapshot_id=auth.snapshot_id("b", url), principal_id="B",
    )
    assert sent == []
    assert not send(base, ToolContext("run", "cross")).is_error
    assert len(sent) == 1
    assert gate.check(
        channel="proxy", run_id="run", call_id="cross", method="POST", url=url,
        headers=sent[0].headers.multi_items(), body=sent[0].content,
    )
    assert gate.proxy_attested("run", "cross")
    assert not gate.check(
        channel="proxy", run_id="run", call_id="cross", method="POST", url=url,
        headers=sent[0].headers.multi_items(), body=sent[0].content,
    )


def test_proxy_reservation_is_one_use_and_receipt_requires_dispatch():
    url = "https://site.test/accounts?view=one"
    body = '{"account_id":"A","note":"unique"}'
    auth = AuthContextStore()
    auth.register(
        "b", origin="https://site.test", headers={"Authorization": "Bearer b"},
        principal_id="B",
    )
    gate = BolaPostGate([url], [_grant(auth, body, url)])
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
        request = client.build_request(
            "POST", url, headers=auth.inject("b", url, {"Content-Type": "application/json"}),
            content=body,
        )
    args = dict(
        channel="proxy", run_id="run", call_id="cross", method="POST", url=url,
        headers=request.headers.multi_items(), body=request.content,
    )
    assert gate.check(**args, reserve_proxy=True)
    assert gate.receipts("run", "cross")[1] is None
    assert not gate.proxy_attested("run", "cross")
    assert not gate.check(**args, reserve_proxy=True)
    with pytest.raises(ValueError):
        gate.attest_proxy_dispatch("run", "cross", "0" * 64)
    digest = prepared_request_digest(
        request.method, str(request.url), request.headers.multi_items(), request.content,
    )
    gate.attest_proxy_dispatch("run", "cross", digest)
    assert gate.receipts("run", "cross")[1][0] == digest
    assert gate.proxy_attested("run", "cross")
    with pytest.raises(ValueError):
        gate.attest_proxy_dispatch("run", "cross", digest)


@pytest.mark.parametrize("changed_header", [
    {"X-Harness-Role": "admin"},
    {"Host": "other.site.test"},
])
def test_direct_post_rejects_unapproved_wire_headers_before_dispatch(changed_header):
    url = "https://site.test/accounts"
    body = '{"account_id":"A"}'
    sent = []
    auth = AuthContextStore()
    auth.register(
        "b", origin="https://site.test", headers={"Authorization": "Bearer b"},
        principal_id="B",
    )
    gate = BolaPostGate([url], [_grant(auth, body, url)])
    def make_send():
        tools = {tool.name: tool for tool in http_tools(
            TransactionStore(), ToolLimits(), auth_store=auth,
            transport=httpx.MockTransport(
                lambda req: (sent.append(req), httpx.Response(200))[1]
            ),
            bola_post_gate=gate,
        )}
        return tools["http_send"].handler

    send = make_send()
    args = {
        "url": url, "method": "POST", "auth_context_id": "b", "body": body,
        "headers": {"Content-Type": "application/json", **changed_header},
    }
    denied = send(args, ToolContext("run", "cross"))
    assert denied.is_error
    assert sent == []
    assert gate.receipts("run", "cross")[0] is None

    # A denial leaves the approved call available.
    args["headers"] = {"Content-Type": "application/json"}
    send = make_send()
    assert not send(args, ToolContext("run", "cross")).is_error
    assert len(sent) == 1


def test_direct_request_strips_only_internal_headers_before_prepare():
    sent = []
    tools = {tool.name: tool for tool in http_tools(
        TransactionStore(), ToolLimits(),
        transport=httpx.MockTransport(lambda req: (sent.append(req), httpx.Response(200))[1]),
    )}
    result = tools["http_request"].handler({
        "url": "https://site.test/inspect",
        "headers": {
            "X-Harness-Run-Id": "spoofed", "x-base-harness-trace": "spoofed",
            "X-Harness-Role": "reader",
        },
    }, ToolContext("run", "read"))
    assert not result.is_error
    assert len(sent) == 1
    assert "x-harness-run-id" not in sent[0].headers
    assert "x-base-harness-trace" not in sent[0].headers
    assert sent[0].headers["x-harness-role"] == "reader"


def test_dynamic_source_grant_uses_actual_prepared_request_before_dispatch():
    url = "https://site.test/normal-post?view=one"
    body = '{"account_id":"B","note":"unique"}'
    previews = []
    sent = []
    auth = AuthContextStore()
    auth.register(
        "b", origin="https://site.test", headers={"Authorization": "Bearer b"},
        principal_id="B",
    )

    def reviewer(preview):
        previews.append(preview)
        return (ExactPostGrant(
            run_id=preview.run_id, call_id=preview.call_id, purpose="source",
            method=preview.method, url=preview.url,
            body_sha256=preview.body_sha256, request_sha256=preview.request_sha256,
            principal_id="B", auth_context_id=preview.auth_context_id,
            auth_snapshot_id=preview.auth_snapshot_id,
            source_transaction_id="", source_sha256="", candidate_id="case",
            selector="/account_id", source_side_effect_free=True,
        ),)

    gate = BolaPostGate([url], source_grant_reviewer=reviewer)
    store = TransactionStore()
    tools = {tool.name: tool for tool in http_tools(
        store, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda req: (sent.append(req), httpx.Response(200))[1]),
        bola_post_gate=gate,
    )}
    args = {"url": url, "method": "POST", "auth_context_id": "b",
            "headers": {"Content-Type": "application/json"}, "body": body}
    assert not tools["http_send"].handler(args, ToolContext("run", "new-source")).is_error
    assert len(previews) == len(sent) == 1
    assert previews[0].body == sent[0].content
    assert previews[0].request_sha256 == gate.grant_for("run", "new-source").request_sha256
    assert gate.receipts("run", "new-source")[0] is not None
    assert not gate.check(
        channel="tool", run_id="run", call_id="new-source", method="POST", url=url,
        headers=sent[0].headers.multi_items(), body=sent[0].content,
        auth_context_id="b", auth_snapshot_id=auth.snapshot_id("b", url), principal_id="B",
    )


def test_dynamic_source_requiring_b_restore_blocks_without_preissued_restore():
    url = "https://site.test/normal-post"
    body = b'{"account_id":"B"}'

    def incomplete_reviewer(preview):
        return (ExactPostGrant(
            run_id=preview.run_id, call_id=preview.call_id, purpose="source",
            method="POST", url=preview.url, body_sha256=preview.body_sha256,
            request_sha256=preview.request_sha256, principal_id="B",
            auth_context_id="b", auth_snapshot_id="snapshot",
            source_transaction_id="", source_sha256="", candidate_id="case",
            selector="/account_id", required_restore_call_id="b-restore",
        ),)

    gate = BolaPostGate([url], source_grant_reviewer=incomplete_reviewer)
    headers = [("Content-Type", "application/json")]
    assert not gate.check(
        channel="tool", run_id="run", call_id="source", method="POST", url=url,
        headers=headers, body=body, auth_context_id="b", auth_snapshot_id="snapshot",
        principal_id="B",
    )
    assert gate.grant_for("run", "source") is None


def test_dynamic_source_bundle_binds_b_restore_to_prepared_source_before_send():
    url = "https://site.test/normal-post"
    source_body = b'{"account_id":"B","value":"new"}'
    restore_body = b'{"account_id":"B","value":"old"}'
    headers = (("Content-Type", "application/json"),)

    def reviewer(preview):
        return (
            ExactPostGrant(
                preview.run_id, preview.call_id, "source", "POST", preview.url,
                preview.body_sha256, preview.request_sha256, "B", "b",
                preview.auth_snapshot_id, "", "", "case", "/account_id",
                required_restore_call_id="b-restore",
            ),
            ExactPostGrant(
                preview.run_id, "b-restore", "requester_restore", "POST", url,
                hashlib.sha256(restore_body).hexdigest(),
                prepared_request_digest("POST", url, headers, restore_body),
                "B", "b", preview.auth_snapshot_id, preview.call_id,
                preview.request_sha256, "case", "/account_id",
            ),
        )

    gate = BolaPostGate([url], source_grant_reviewer=reviewer)
    assert gate.check(
        channel="tool", run_id="run", call_id="source", method="POST", url=url,
        headers=headers, body=source_body, auth_context_id="b",
        auth_snapshot_id="snapshot", principal_id="B",
    )
    assert gate.grant_issued_at("run", "b-restore") <= gate.receipts("run", "source")[0][2]
    assert gate.check(
        channel="proxy", run_id="run", call_id="source", method="POST", url=url,
        headers=headers, body=source_body,
    )


@pytest.mark.parametrize("purpose,context_id,expected_principal", [
    ("source", "b", "B"),
    ("requester_restore", "b", "B"),
    ("cross", "b", "B"),
    ("owner_restore", "a", "A"),
])
def test_grant_principal_must_match_trusted_sender_before_dispatch(
    purpose, context_id, expected_principal
):
    url = "https://site.test/update"
    body = '{"account_id":"A"}'
    auth = AuthContextStore()
    for identifier, principal in (("a", "A"), ("b", "B")):
        auth.register(
            identifier, origin="https://site.test",
            headers={"Authorization": f"Bearer {principal}"}, principal_id=principal,
        )
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
        request = client.build_request(
            "POST", url,
            headers=auth.inject(context_id, url, {"Content-Type": "application/json"}),
            content=body,
        )
    valid = ExactPostGrant(
        run_id="run", call_id=purpose, purpose=purpose, method="POST", url=url,
        body_sha256=hashlib.sha256(body.encode()).hexdigest(),
        request_sha256=prepared_request_digest(
            request.method, str(request.url), request.headers.multi_items(), request.content,
        ),
        principal_id=expected_principal, auth_context_id=context_id,
        auth_snapshot_id=auth.snapshot_id(context_id, url),
        source_transaction_id="" if purpose == "source" else "source",
        source_sha256="" if purpose == "source" else "f" * 64,
        candidate_id="candidate", selector="/account_id",
        source_side_effect_free=purpose == "source",
    )
    args = {
        "url": url, "method": "POST", "auth_context_id": context_id,
        "headers": {"Content-Type": "application/json"}, "body": body,
    }
    sent = []

    def send_with(grant):
        tools = {tool.name: tool for tool in http_tools(
            TransactionStore(), ToolLimits(), auth_store=auth,
            transport=httpx.MockTransport(
                lambda req: (sent.append(req), httpx.Response(200))[1]
            ),
            bola_post_gate=BolaPostGate([url], [grant]),
        )}
        return tools["http_send"].handler(args, ToolContext("run", purpose))

    assert send_with(replace(valid, principal_id="A" if expected_principal == "B" else "B"))\
        .is_error
    assert sent == []
    assert not send_with(valid).is_error
    assert len(sent) == 1
