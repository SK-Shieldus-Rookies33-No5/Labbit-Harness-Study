"""정책 범위와 검사 오류의 차단 동작을 검증한다."""

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from base_harness.config import Approval, PolicyConfig
from base_harness.policy import ApprovalRequest, DefaultPolicyGuard
from base_harness.policy import guard as guard_module
from base_harness.protocols import PolicyGuard
from base_harness.types import PolicyDecision, ToolSpec


def spec(**kwargs: Any) -> ToolSpec:
    return ToolSpec("test", "test", {"type": "object"}, lambda args, ctx: "", **kwargs)


@pytest.mark.parametrize(
    "hosts, url, allowed",
    [
        (("localhost",), "http://LOCALHOST:8123/path", True),
        (("LOCALHOST",), "https://localhost", True),
        (("localhost",), "http://other.test", False),
        (("localhost:8000",), "http://localhost:8000", True),
        (("localhost:8000",), "http://localhost:8001", False),
        (("localhost:80",), "http://localhost", True),
        (("localhost:443",), "https://localhost", True),
        (("localhost:80",), "https://localhost", False),
        (("localhost",), "http://user@localhost", False),
        (("localhost",), "http://user:pass@localhost", False),
        (("localhost",), "ftp://localhost", False),
        (("localhost",), "http://evil-localhost", False),
        (("localhost",), "http://localhost.evil.test", False),
        ((), "http://localhost", False),
        (("localhost",), "http://localhost:invalid", False),
        (("localhost",), "http:///path", False),
        (("localhost",), 123, False),
        (("localhost",), None, False),
        (("[::1]:80",), "http://[::1]", True),
    ],
)
def test_url_scope(hosts: tuple[str, ...], url: Any, allowed: bool) -> None:
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=hosts))
    result = guard.check(spec(url_params=("url",)), {"url": url})
    assert result.allowed is allowed
    if not allowed:
        assert result.rule == "url_scope"


def test_missing_scope_arguments() -> None:
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=(), allowed_paths=()))
    assert guard.check(spec(url_params=("url",), path_params=("path",)), {}).allowed


@pytest.mark.parametrize(
    "path, allowed",
    [
        ("/api/exact", True),
        ("/api/exact/child", False),
        ("/objects", True),
        ("/objects/123", True),
        ("/other", False),
    ],
)
def test_url_path_scope(path: str, allowed: bool) -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(
            allowed_hosts=("example.test",),
            allowed_url_paths=("/api/exact", "/objects/**"),
        )
    )
    result = guard.check(spec(url_params=("url",)), {"url": f"https://example.test{path}"})
    assert result.allowed is allowed


def test_multiple_urls_are_all_checked() -> None:
    guard = DefaultPolicyGuard(PolicyConfig())
    assert not guard.check(
        spec(url_params=("a", "b")), {"a": "http://localhost", "b": "http://evil.test"}
    ).allowed


def test_path_scope(tmp_path: Path) -> None:
    root = tmp_path / "allowed"
    root.mkdir()
    guard = DefaultPolicyGuard(PolicyConfig(allowed_paths=(str(root),)))
    tool = spec(path_params=("path",))
    assert guard.check(tool, {"path": str(root / "inside.txt")}).allowed
    assert guard.check(tool, {"path": str(root)}).allowed
    assert not guard.check(tool, {"path": str(tmp_path / "outside")}).allowed
    assert not guard.check(tool, {"path": str(root / ".." / "outside")}).allowed
    assert not guard.check(tool, {"path": 123}).allowed
    assert not DefaultPolicyGuard(PolicyConfig()).check(tool, {"path": str(root)}).allowed


def test_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)
    guard = DefaultPolicyGuard(PolicyConfig(allowed_paths=(str(root),)))
    assert not guard.check(spec(path_params=("path",)), {"path": str(root / "link" / "a")}).allowed


def test_allowed_paths_are_resolved(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    link = tmp_path / "link"
    link.symlink_to(root, target_is_directory=True)
    guard = DefaultPolicyGuard(PolicyConfig(allowed_paths=(str(link),)))
    assert guard.check(spec(path_params=("path",)), {"path": str(root / "a")}).allowed


def test_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(spec: ToolSpec, arguments: dict[str, Any], config: PolicyConfig) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(guard_module, "url_scope", broken)
    result = DefaultPolicyGuard(PolicyConfig()).check(spec(), {})
    assert result == PolicyDecision.deny("url_scope", "RuntimeError: boom")


# --------------------------------------------------------------------------- 승인

NOW = datetime(2026, 11, 13, tzinfo=UTC)
SEND = ToolSpec(
    "http_send",
    "send",
    {"type": "object"},
    lambda args, ctx: "",
    mutating=True,
    url_params=("url",),
)
LOGIN = Approval("A-1", "http_send", "POST", "http://localhost/login", max_calls=2)


def approval_guard(*approvals: Approval) -> DefaultPolicyGuard:
    config = PolicyConfig(allowed_hosts=("localhost",), approvals=approvals)
    return DefaultPolicyGuard(config, clock=lambda: NOW)


def test_mutating_tool_without_approval_is_denied() -> None:
    result = approval_guard().check(SEND, {"url": "http://localhost/login", "method": "POST"})
    assert (result.allowed, result.rule) == (False, "approval")


def test_matching_approval_allows_and_reports_ref() -> None:
    result = approval_guard(LOGIN).check(
        SEND, {"url": "http://LOCALHOST:80/login?next=/", "method": "post"}
    )
    assert (result.allowed, result.approval_ref) == (True, "A-1")


def test_wildcard_approval_matches_host_and_path_with_shared_budget() -> None:
    approval = replace(LOGIN, url="http://*.example.test/api/*", max_calls=2)
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("one.example.test", "two.example.test"), approvals=(approval,)),
        clock=lambda: NOW,
    )
    for host in ("one.example.test", "two.example.test"):
        result = guard.check(SEND, {"url": f"http://{host}/api/orders?x=1", "method": "POST"})
        assert (result.allowed, result.approval_ref) == (True, "A-1")
    assert not guard.check(
        SEND, {"url": "http://one.example.test/api/other", "method": "POST"}
    ).allowed


@pytest.mark.parametrize("url", [
    "http://example.test/api/orders",
    "http://evil-example.test/api/orders",
    "http://one.example.test/other/api/orders",
    "http://one.example.test:8080/api/orders",
    "https://one.example.test/api/orders",
])
def test_wildcard_approval_respects_url_boundaries(url: str) -> None:
    approval = replace(LOGIN, url="http://*.example.test/api/*")
    guard = DefaultPolicyGuard(
        PolicyConfig(
            allowed_hosts=(
                "example.test", "evil-example.test", "one.example.test", "one.example.test:8080"
            ),
            approvals=(approval,),
        ),
        clock=lambda: NOW,
    )
    assert not guard.check(SEND, {"url": url, "method": "POST"}).allowed


@pytest.mark.parametrize(
    "arguments",
    [
        {"url": "http://localhost/login", "method": "DELETE"},
        {"url": "http://localhost/login/admin", "method": "POST"},
        {"url": "http://localhost:8080/login", "method": "POST"},
        {"url": "https://localhost/login", "method": "POST"},
    ],
)
def test_approval_does_not_widen(arguments: dict[str, Any]) -> None:
    assert approval_guard(LOGIN).check(SEND, arguments).rule == "approval"


def test_approval_for_another_tool_does_not_apply() -> None:
    other = replace(LOGIN, tool="other_tool")
    assert (
        not approval_guard(other)
        .check(SEND, {"url": "http://localhost/login", "method": "POST"})
        .allowed
    )


def test_call_budget_is_consumed() -> None:
    guard = approval_guard(LOGIN)
    arguments = {"url": "http://localhost/login", "method": "POST"}
    assert [guard.check(SEND, arguments).allowed for _ in range(3)] == [True, True, False]
    assert "budget exhausted" in guard.check(SEND, arguments).reason


def test_interactive_approval_allows_exact_write_and_one_restore() -> None:
    requests: list[ApprovalRequest] = []
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)),
        approval_prompt=lambda request: requests.append(request) or True,
    )
    arguments = {
        "url": "http://localhost/accounts/a",
        "method": "PATCH",
        "auth_context_id": "REQUESTER",
        "body": '{"alias":"check"}',
    }
    decisions = [guard.check(SEND, arguments) for _ in range(3)]
    assert [item.allowed for item in decisions] == [True, True, True]
    assert len(requests) == 2
    assert requests[0] == ApprovalRequest(
        tool="http_send",
        method="PATCH",
        url="http://localhost:80/accounts/a",
        auth_context_id="REQUESTER",
        body_preview='{"alias":"check"}',
    )
    assert decisions[0].approval_ref == decisions[1].approval_ref
    assert decisions[2].approval_ref != decisions[1].approval_ref


def test_interactive_approval_decline_is_remembered_and_delete_never_prompts() -> None:
    requests: list[ApprovalRequest] = []
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)),
        approval_prompt=lambda request: requests.append(request) or False,
    )
    patch = {"url": "http://localhost/accounts/a", "method": "PATCH"}
    assert not guard.check(SEND, patch).allowed
    assert not guard.check(SEND, patch).allowed
    assert len(requests) == 1
    delete = {"url": "http://localhost/accounts/a", "method": "DELETE"}
    decision = guard.check(SEND, delete)
    assert not decision.allowed
    assert "never permits DELETE" in decision.reason
    assert len(requests) == 1


def test_out_of_scope_call_does_not_spend_budget() -> None:
    outside = replace(LOGIN, url="http://other.test/login", max_calls=1)
    guard = approval_guard(outside)
    blocked = guard.check(SEND, {"url": "http://other.test/login", "method": "POST"})
    assert blocked.rule == "url_scope"


def test_expired_approval_is_denied() -> None:
    expired = replace(LOGIN, expires_at="2026-11-13T00:00:00+00:00")
    valid = replace(LOGIN, expires_at="2026-11-13T00:00:01+00:00")
    arguments = {"url": "http://localhost/login", "method": "POST"}
    assert "expired" in approval_guard(expired).check(SEND, arguments).reason
    assert approval_guard(valid).check(SEND, arguments).allowed


def test_read_only_tool_needs_no_approval() -> None:
    assert isinstance(approval_guard(), PolicyGuard)
    assert approval_guard().check(spec(url_params=("url",)), {"url": "http://localhost/"}).allowed


def test_interactive_http_permission_limits_read_calls_and_keeps_host_scope() -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True
    )
    read = ToolSpec(
        "http_request", "read", {"type": "object"}, lambda args, ctx: "", url_params=("url",)
    )
    arguments = {"url": "http://localhost/api/items", "method": "GET"}
    assert guard.check(read, arguments).rule == "permission"
    guard.grant_http_permission(
        Approval("READ-1", "http_request", "GET", "http://localhost/api/*", max_calls=1)
    )
    assert guard.check(read, arguments).allowed
    assert guard.check(read, arguments).rule == "permission"
    guard.grant_http_permission(
        Approval("READ-2", "http_request", "GET", "http://localhost/api/items", max_calls=1)
    )
    assert guard.check(read, arguments).approval_ref == "READ-2"
    assert guard.check(read, arguments).rule == "permission"
    outside = guard.check(read, {"url": "http://other.test/api/items", "method": "GET"})
    assert outside.rule == "url_scope"
