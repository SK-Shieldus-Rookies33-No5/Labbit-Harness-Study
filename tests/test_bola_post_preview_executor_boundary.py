"""The public tool executor must gate a reviewed POST preview before any sender work."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

import base_harness.app as app_module
from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig
from base_harness.errors import PermissionRequestDenied
from base_harness.model import ScriptedClient
from base_harness.planner.iterative import decision_schema
from base_harness.review_approvals import _request as parse_review_request
from base_harness.tools.builtin.bola.normal_capture import NormalFlowApprovalLedger
from base_harness.tools.builtin.bola.observed_post import OperatorPostReviewBook
from base_harness.types import ObjectiveSpec, ToolCall, ToolContext, ToolSpec, ToolStatus


def _approve(engine, requests, mapping=None):
    reviewed = engine._permission_gate(requests, mapping)
    if hasattr(reviewed, "grant"):
        reviewed.grant()
        return True
    return reviewed


URL = "https://bank.test/api/accounts/B2/alias"


def _engine(tmp_path, reviewer, *, url=URL):
    def make_book(run_dir, run_id):
        return OperatorPostReviewBook(run_dir / "post_reviews.sqlite3", run_id=run_id)

    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ),
        model=ScriptedClient([]),
        use_http_proxy=True,
        operator_normal_flow_approval_provider=lambda _dir, _run: (
            NormalFlowApprovalLedger(), lambda **_review: ()
        ),
        operator_post_review_provider=make_book,
        operator_trusted_principal_binder=lambda _dir, _run, _store, _auth: (
            lambda **_binding: False
        ),
        operator_post_preview_bundle_provider=lambda *_args: (
            lambda _preview, _call_id: None
        ),
    )
    engine = harness._build_engine(
        ObjectiveSpec(f"Review {url}"), tmp_path,
        planner_model=None, revalidator=None, exporter=None,
        permission_reviewer=reviewer,
    )
    assert "bola_send_normal_post_preview" in engine._worker._registry.names()
    return engine


def _post_request(url=URL, *, count=1, method="POST"):
    return ({
        "tool": "bola_send_normal_post_preview", "method": method,
        "url": url, "max_calls": count,
    },)


def test_planner_and_recovery_accept_separate_post_preview_permission(tmp_path):
    engine = _engine(tmp_path, lambda _requests: True)
    names = decision_schema(engine._worker._registry, LoopLimits(), None)[
        "properties"]["permission_requests"]["items"]["properties"]["tool"]["enum"]
    assert "bola_send_normal_post_preview" in names
    assert parse_review_request(_post_request()[0]) == _post_request()[0]


def test_post_preview_permission_is_exact_one_use_and_denied_by_default(tmp_path):
    reviewed = []

    def reviewer(requests):
        reviewed.append(requests)
        return True

    url = URL + "?action=alias"
    engine = _engine(tmp_path, reviewer, url=url)
    tool = "bola_send_normal_post_preview"
    context = ToolContext("worker", "source")
    def call(target):
        return ToolCall("source", tool, {
            "preview_id": "missing-preview", "url": target, "method": "POST",
        })
    executor = engine._worker._executor
    assert executor.execute(call(url), context).status is ToolStatus.BLOCKED
    assert reviewed == []
    with pytest.raises(PermissionRequestDenied, match="method_not_allowed"):
        _approve(engine, _post_request(url, count=2))
    with pytest.raises(PermissionRequestDenied, match="method_not_allowed"):
        _approve(engine, _post_request(url, method="DELETE"))
    assert reviewed == []
    assert _approve(engine, _post_request(url)) is True
    assert len(reviewed) == 1
    assert reviewed[0][0].url == url
    assert reviewed[0][0].max_calls == 1
    assert executor.execute(call(URL + "?action=delete"), context).status is ToolStatus.BLOCKED
    # The exact approved tool call reaches the private preview boundary; no
    # preview exists, so the sender still cannot dispatch a network request.
    assert executor.execute(call(url), context).status is ToolStatus.ERROR
    assert executor.execute(call(url), context).status is ToolStatus.BLOCKED
    assert engine._worker._store.records("worker") == {}


def test_post_preview_permission_reviewer_denial_leaves_zero_grants(tmp_path):
    engine = _engine(tmp_path, lambda _requests: False)
    with pytest.raises(PermissionRequestDenied, match="reviewer_declined"):
        _approve(engine, _post_request())
    outcome = engine._worker._executor.execute(ToolCall(
        "source", "bola_send_normal_post_preview",
        {"preview_id": "missing", "url": URL, "method": "POST"},
    ), ToolContext("worker", "source"))
    assert outcome.status is ToolStatus.BLOCKED
    assert engine._worker._store.records("worker") == {}


def test_post_preview_proxy_grant_covers_only_source_and_restore(tmp_path, monkeypatch):
    @dataclass
    class FakeProxy:
        guard: object

        def start(self):
            return self

        def close(self):
            pass

    proxy = []

    def make_proxy(_traffic, **kwargs):
        result = FakeProxy(kwargs["guard"])
        proxy.append(result)
        return result

    monkeypatch.setattr(app_module, "HttpForwardProxy", make_proxy)
    engine = _engine(tmp_path, lambda _requests: True)
    close = engine._on_open_resources()
    try:
        assert _approve(engine, _post_request()) is True
        assert len(proxy) == 1
        guard = proxy[0].guard
        spec = ToolSpec(
            name="http_proxy", description="test proxy approval", parameters={},
            handler=lambda *_args: None, mutating=True, url_params=("url",),
        )
        arguments = {"method": "POST", "url": URL}
        assert guard.check(spec, arguments).allowed
        assert not guard.check(spec, {"method": "POST", "url": URL + "?action=delete"}).allowed
        assert guard.check(spec, arguments).allowed
        assert not guard.check(spec, arguments).allowed
        assert not guard.check(spec, {"method": "DELETE", "url": URL}).allowed
    finally:
        close()


def test_post_preview_requires_outer_http_approval_before_operator_bundle(tmp_path):
    """An in-scope POST cannot reach a reviewer or sender through an unapproved tool call."""
    reviewed = []
    book = None

    def make_book(run_dir, run_id):
        nonlocal book
        book = OperatorPostReviewBook(run_dir / "post_reviews.sqlite3", run_id=run_id)
        return book

    def make_bundle(_run_dir, _run_id, _store, _auth, _book):
        def review(preview, transaction_id):
            reviewed.append((preview.preview_id, transaction_id))
            return None

        return review

    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ),
        model=ScriptedClient([]),
        use_http_proxy=True,
        operator_normal_flow_approval_provider=lambda _dir, _run: (
            NormalFlowApprovalLedger(), lambda **_review: ()
        ),
        operator_post_review_provider=make_book,
        operator_trusted_principal_binder=lambda _dir, _run, _store, _auth: (
            lambda **_binding: False
        ),
        operator_post_preview_bundle_provider=make_bundle,
    )
    engine = harness._build_engine(
        ObjectiveSpec("Review one local BOLA POST"), tmp_path,
        planner_model=None, revalidator=None, exporter=None,
        permission_reviewer=lambda _requests: True,
    )
    tool_name = "bola_send_normal_post_preview"
    assert tool_name in engine._worker._registry.names()
    call = ToolCall("source", tool_name, {
        "preview_id": "private-preview", "url": URL, "method": "POST",
    })
    context = ToolContext("worker", "source")
    denied = engine._worker._executor.execute(call, context)
    assert denied.status is ToolStatus.BLOCKED
    assert reviewed == []
    assert engine._worker._store.records("worker") == {}
    assert book is not None and book.audit_id_for("source", "worker", "source") == ""

    guard = engine._worker._executor.guard
    guard.grant_approval(Approval(
        tool=tool_name, method="POST", url=URL, max_calls=1,
        approval_ref="operator-exact-post",
    ))
    # The outer approval alone cannot create a source when the exact browser
    # preview and operator bundle are absent.
    still_denied = engine._worker._executor.execute(call, context)
    assert still_denied.status is not ToolStatus.OK
    assert reviewed == []
    assert engine._worker._store.records("worker") == {}
    assert book.audit_id_for("source", "worker", "source") == ""
