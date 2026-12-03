"""Operator-approved query POSTs retain their raw URL through both HTTP guards."""

from dataclasses import dataclass

import pytest

import base_harness.app as app_module
from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, PolicyConfig
from base_harness.errors import PermissionRequestDenied
from base_harness.model import ScriptedClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.types import ObjectiveSpec, ToolSpec


def _approve(engine, requests, mapping=None):
    reviewed = engine._permission_gate(requests, mapping)
    if hasattr(reviewed, "grant"):
        reviewed.grant()
        return True
    return reviewed


BASE = "https://bank.test/api/accounts/A1/alias"
ALIAS = BASE + "?action=alias&mode=1"
DELETE = BASE + "?action=delete&mode=1"


def _spec(name: str) -> ToolSpec:
    return ToolSpec(
        name=name, description="test approval", parameters={},
        handler=lambda *_args: None, mutating=True, url_params=("url",),
    )


def _proposal(url: str = ALIAS, *, method: str = "POST", count: int = 1):
    return ({"tool": "http_send", "method": method, "url": url, "max_calls": count},)


def _engine(tmp_path, reviewer):
    harness = Harness(
        HarnessConfig(
            capture_model_exchanges=False,
            policy=PolicyConfig(allowed_hosts=("bank.test",)),
        ),
        model=ScriptedClient([]), use_http_proxy=True,
    )
    return harness._build_engine(
        ObjectiveSpec("Review a query POST"), tmp_path,
        planner_model=None, revalidator=None, exporter=None,
        permission_reviewer=reviewer,
    )


def test_query_post_operator_proposal_requires_exact_one_call(tmp_path):
    reviewed = []

    def reviewer(approvals):
        reviewed.extend(approvals)
        return True

    engine = _engine(tmp_path, reviewer)
    guard = engine._worker._executor.guard
    send = _spec("http_send")
    assert not guard.check(send, {"method": "POST", "url": ALIAS}).allowed
    for request in (
        _proposal(method="DELETE"), _proposal(count=2),
        _proposal(BASE + "?action=*"), _proposal(BASE + "/*?action=alias"),
    ):
        with pytest.raises(PermissionRequestDenied):
            _approve(engine, request)
    assert reviewed == []
    assert _approve(engine, _proposal()) is True
    assert len(reviewed) == 1
    assert reviewed[0].approval_ref.startswith("RUN-POST-EXACT-")
    assert reviewed[0].url == ALIAS
    assert reviewed[0].max_calls == 1
    assert not guard.check(send, {"method": "POST", "url": DELETE}).allowed
    assert not guard.check(
        send, {"method": "POST", "url": BASE + "?mode=1&action=alias"}
    ).allowed
    assert not guard.check(send, {"method": "DELETE", "url": ALIAS}).allowed
    assert guard.check(send, {"method": "POST", "url": ALIAS}).allowed
    assert not guard.check(send, {"method": "POST", "url": ALIAS}).allowed


def test_planner_get_proposal_covers_path_with_any_query_and_post_stays_exact(tmp_path):
    reviewed = []

    def reviewer(approvals):
        reviewed.extend(approvals)
        return True

    engine = _engine(tmp_path, reviewer)
    guard = engine._worker._executor.guard
    read = ToolSpec(
        name="http_request", description="test read", parameters={},
        handler=lambda *_args: None, url_params=("url",),
    )
    item = "https://bank.test/api/items"
    get = ({"tool": "http_request", "method": "GET", "url": item, "max_calls": 2},)
    # Approval URLs still may not carry a query, fragment or wildcard.
    for url in (item + "?q=1", item + "#top", item + "?q=*"):
        with pytest.raises(PermissionRequestDenied, match="invalid_url"):
            _approve(engine, ({**get[0], "url": url},))
    assert reviewed == []
    assert _approve(engine, get) is True
    (approval,) = reviewed
    assert approval.approval_ref.startswith("RUN-")
    assert "EXACT" not in approval.approval_ref
    assert approval.url == item and approval.max_calls == 2
    # Other path, host and method stay denied without spending the grant.
    assert not guard.check(read, {"method": "GET", "url": item + "/1?q=1"}).allowed
    assert not guard.check(read, {"method": "GET", "url": "https://other.test/api/items?q=1"}).allowed
    assert not guard.check(read, {"method": "HEAD", "url": item + "?q=1"}).allowed
    # Query values may vary on the approved path; each call spends one approved call.
    first = guard.check(read, {"method": "GET", "url": item + "?marker=m1"})
    second = guard.check(read, {"method": "GET", "url": item + "?probe=p2&page=3"})
    assert first.allowed and second.allowed
    assert (first.approval_remaining, second.approval_remaining) == (1, 0)
    assert not guard.check(read, {"method": "GET", "url": item}).allowed
    # The query POST rule is unchanged: it needs its own exact one-call approval.
    send = _spec("http_send")
    assert not guard.check(send, {"method": "POST", "url": ALIAS}).allowed
    assert _approve(engine, _proposal()) is True
    assert reviewed[-1].approval_ref.startswith("RUN-POST-EXACT-")
    assert not guard.check(send, {"method": "POST", "url": DELETE}).allowed
    assert guard.check(send, {"method": "POST", "url": ALIAS}).allowed


def test_query_post_reviewer_decline_leaves_no_send_permission(tmp_path):
    engine = _engine(tmp_path, lambda _approvals: False)
    with pytest.raises(PermissionRequestDenied, match="reviewer_declined"):
        _approve(engine, _proposal())
    assert not engine._worker._executor.guard.check(
        _spec("http_send"), {"method": "POST", "url": ALIAS}
    ).allowed


def test_exact_query_post_does_not_consume_static_broad_approval():
    static = Approval("STATIC", "http_send", "POST", BASE, max_calls=3)
    exact = Approval("RUN-POST-EXACT-1", "http_send", "POST", ALIAS, max_calls=1)
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.test",), approvals=(static, exact)),
        require_http_permissions=True,
    )
    guard.grant_http_permission(exact)
    send = _spec("http_send")
    assert not guard.check(send, {"method": "POST", "url": DELETE}).allowed
    accepted = guard.check(send, {"method": "POST", "url": ALIAS})
    assert accepted.allowed and accepted.approval_ref == exact.approval_ref
    assert not guard.check(send, {"method": "POST", "url": ALIAS}).allowed
    # Static policies retain their existing path-only matching when interactive
    # permission enforcement is not enabled.
    static_guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("bank.test",), approvals=(static,))
    )
    assert static_guard.check(send, {"method": "POST", "url": DELETE}).allowed


def test_query_post_mirror_grants_one_proxy_call_per_approved_cross_or_restore(
    tmp_path, monkeypatch,
):
    @dataclass
    class FakeProxy:
        guard: DefaultPolicyGuard

        def start(self):
            return self

        def close(self):
            pass

    proxies = []

    def proxy_factory(_traffic, **kwargs):
        proxy = FakeProxy(kwargs["guard"])
        proxies.append(proxy)
        return proxy

    monkeypatch.setattr(app_module, "HttpForwardProxy", proxy_factory)
    engine = _engine(tmp_path, lambda _approvals: True)
    close = engine._on_open_resources()
    try:
        assert _approve(engine, _proposal())
        assert len(proxies) == 1
        proxy_guard = proxies[0].guard
        proxy = _spec("http_proxy")
        assert not proxy_guard.check(proxy, {"method": "POST", "url": DELETE}).allowed
        assert not proxy_guard.check(proxy, {"method": "DELETE", "url": ALIAS}).allowed
        assert proxy_guard.check(proxy, {"method": "POST", "url": ALIAS}).allowed
        assert not proxy_guard.check(proxy, {"method": "POST", "url": ALIAS}).allowed
        # A separately reviewed restore call receives its own one-use budget.
        assert _approve(engine, _proposal())
        assert proxy_guard.check(proxy, {"method": "POST", "url": ALIAS}).allowed
        assert not proxy_guard.check(proxy, {"method": "POST", "url": ALIAS}).allowed
    finally:
        close()
