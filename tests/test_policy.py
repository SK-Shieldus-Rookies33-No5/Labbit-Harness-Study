"""정책 범위와 검사 오류의 차단 동작을 검증한다."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.policy import guard as guard_module
from base_harness.protocols import PolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.types import PolicyDecision, ToolCall, ToolContext, ToolSpec, ToolStatus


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


def test_multiple_urls_are_all_checked() -> None:
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("localhost",)))
    tool = spec(url_params=("a", "b"))
    assert guard.check(tool, {"a": "http://localhost/a", "b": "http://localhost/b"}).allowed
    for arguments in (
        {"a": "http://localhost/a", "b": "http://evil.test/b"},
        {"a": "http://evil.test/a", "b": "http://localhost/b"},
    ):
        decision = guard.check(tool, arguments)
        assert (decision.allowed, decision.rule) == (False, "url_scope")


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


def test_xss_post_approval_availability_check_does_not_spend_budget() -> None:
    guard = approval_guard(replace(LOGIN, max_calls=1))
    target = "http://localhost/login?next=/"
    assert guard.has_available_approval("http_send", "POST", target)
    assert guard.has_available_approval("http_send", "POST", target)
    assert not guard.has_available_approval("http_send", "GET", target)
    assert guard.check(SEND, {"url": target, "method": "POST"}).allowed
    assert not guard.has_available_approval("http_send", "POST", target)


def test_xss_post_approval_availability_respects_worker_intent() -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True,
    )
    guard.set_worker_intent_resolver({"worker-a": "intent-a", "worker-b": "intent-b"}.get)
    target = "http://localhost/api/comments"
    guard.grant_approval(
        Approval("POST-A", "http_send", "POST", target, max_calls=1),
        intent_id="intent-a",
    )
    assert not guard.has_available_approval("http_send", "POST", target)
    assert guard.has_available_approval(
        "http_send", "POST", target, worker_run_id="worker-a",
    )
    assert not guard.has_available_approval(
        "http_send", "POST", target, worker_run_id="worker-b",
    )
    send = ToolSpec(
        "http_send", "send", {"type": "object"}, lambda args, ctx: "",
        mutating=True, url_params=("url",),
    )
    assert guard.check(
        send, {"url": target, "method": "POST"}, worker_run_id="worker-a",
    ).allowed
    assert not guard.has_available_approval(
        "http_send", "POST", target, worker_run_id="worker-a",
    )


def test_xss_post_approval_availability_binds_exact_query() -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True,
    )
    guard.set_worker_intent_resolver({"worker-a": "intent-a"}.get)
    approved = "http://localhost/api/comments?view=one"
    different = "http://localhost/api/comments?view=two"
    guard.grant_approval(
        Approval("RUN-POST-EXACT-a", "http_send", "POST", approved, max_calls=1),
        intent_id="intent-a",
    )
    assert guard.has_available_approval(
        "http_send", "POST", approved, worker_run_id="worker-a",
    )
    assert not guard.has_available_approval(
        "http_send", "POST", different, worker_run_id="worker-a",
    )


def test_out_of_scope_call_does_not_spend_budget() -> None:
    approval = replace(LOGIN, url="http://*.example.test/login", max_calls=1)
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("inside.example.test",), approvals=(approval,)),
        clock=lambda: NOW,
    )
    blocked = guard.check(SEND, {"url": "http://outside.example.test/login", "method": "POST"})
    assert (blocked.allowed, blocked.rule) == (False, "url_scope")
    arguments = {"url": "http://inside.example.test/login", "method": "POST"}
    allowed = guard.check(SEND, arguments)
    assert (allowed.allowed, allowed.approval_ref) == (True, "A-1")
    exhausted = guard.check(SEND, arguments)
    assert (exhausted.allowed, exhausted.rule) == (False, "approval")
    assert "budget exhausted" in exhausted.reason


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


def test_intent_bound_read_grants_do_not_cross_consume_same_url() -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True
    )
    guard.set_worker_intent_resolver({"worker-a": "intent-a", "worker-b": "intent-b"}.get)
    read = ToolSpec(
        "http_request", "read", {"type": "object"}, lambda args, ctx: "", url_params=("url",)
    )
    arguments = {"url": "http://localhost/api/items/1", "method": "GET"}
    guard.grant_http_permission(
        Approval("READ-A", "http_request", "GET", arguments["url"], max_calls=1),
        intent_id="intent-a",
    )
    guard.grant_http_permission(
        Approval("READ-B", "http_request", "GET", arguments["url"], max_calls=1),
        intent_id="intent-b",
    )
    assert guard.check(read, arguments).rule == "permission"
    assert guard.check(read, arguments, worker_run_id="worker-a").approval_ref == "READ-A"
    assert guard.check(read, arguments, worker_run_id="worker-a").rule == "permission"
    assert guard.check(read, arguments, worker_run_id="worker-b").approval_ref == "READ-B"
    assert guard.check(read, arguments, worker_run_id="worker-b").rule == "permission"


def test_bound_grant_does_not_fall_back_to_legacy_unbound_wildcard() -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True
    )
    guard.set_worker_intent_resolver({"worker-b": "intent-b"}.get)
    read = ToolSpec(
        "http_request", "read", {"type": "object"}, lambda args, ctx: "", url_params=("url",)
    )
    guard.grant_http_permission(
        Approval("LEGACY", "http_request", "GET", "http://localhost/api/*", max_calls=2)
    )
    guard.grant_http_permission(
        Approval("BOUND", "http_request", "GET", "http://localhost/api/items/1"),
        intent_id="intent-a",
    )
    arguments = {"url": "http://localhost/api/items/1", "method": "GET"}
    assert guard.check(read, arguments, worker_run_id="worker-b").rule == "permission"
    assert guard.check(read, {**arguments, "url": "http://localhost/api/items/2"},
                       worker_run_id="worker-b").approval_ref == "LEGACY"


@pytest.mark.parametrize("tool_name, interactive", [
    ("http_send", True), ("http_proxy", False),
    ("xss_send_marker_post", True),
    ("xss_send_planned_post", True),
    ("xss_browser_probe_post", True),
])
def test_mutating_grants_are_bound_to_worker_intent(
    tool_name: str, interactive: bool,
) -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)),
        require_http_permissions=interactive,
    )
    guard.set_worker_intent_resolver({"worker-a": "intent-a", "worker-b": "intent-b"}.get)
    send = ToolSpec(
        tool_name, "send", {"type": "object"}, lambda args, ctx: "",
        mutating=True, url_params=("url",),
    )
    url = "http://localhost/api/items/1"
    arguments = {"url": url, "method": "POST"}
    guard.grant_approval(
        Approval("POST-A", tool_name, "POST", url, max_calls=1),
        intent_id="intent-a",
    )
    guard.grant_approval(
        Approval("POST-B", tool_name, "POST", url, max_calls=1),
        intent_id="intent-b",
    )
    assert not guard.check(send, arguments).allowed
    with ThreadPoolExecutor(max_workers=2) as pool:
        refs = list(pool.map(
            lambda worker_id: guard.check(
                send, arguments, worker_run_id=worker_id,
            ).approval_ref,
            ("worker-a", "worker-b"),
        ))
    assert refs == ["POST-A", "POST-B"]
    assert not guard.check(send, arguments, worker_run_id="worker-a").allowed
    assert not guard.check(send, arguments, worker_run_id="worker-b").allowed


def test_dynamic_get_grant_matches_raw_query_and_static_grant_keeps_path_scope() -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True,
    )
    read = ToolSpec(
        "http_request", "read", {"type": "object"}, lambda args, ctx: "",
        url_params=("url",),
    )
    url = "http://localhost/api/items/1?view=private"
    guard.grant_http_permission(Approval(
        "RUN-GET-EXACT-1", "http_request", "GET", url,
    ))
    assert guard.check(read, {"url": url, "method": "GET"}).allowed
    assert not guard.check(read, {
        "url": url + "&extra=1", "method": "GET",
    }).allowed
    assert not guard.check(read, {
        "url": "http://localhost/api/items/1", "method": "GET",
    }).allowed
    static = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True,
    )
    static.grant_http_permission(Approval(
        "STATIC-READ", "http_request", "GET",
        "http://localhost/api/items/1", max_calls=2,
    ))
    assert static.check(read, {"url": url, "method": "GET"}).allowed

@pytest.mark.parametrize("seconds", [-1, 0, 1])
def test_interactive_read_expiry_boundary_preserves_other_budget(seconds: int) -> None:
    now = NOW + timedelta(seconds=seconds)
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("example.test",)),
        clock=lambda: now,
        require_http_permissions=True,
    )
    read = replace(SEND, name="http_request", mutating=False)
    arguments = {"url": "http://example.test/items", "method": "GET"}
    guard.grant_http_permission(
        Approval("LIMITED", read.name, "GET", arguments["url"], expires_at=NOW.isoformat())
    )
    other = {**arguments, "url": "http://example.test/other"}
    guard.grant_http_permission(Approval("OTHER", read.name, "GET", other["url"]))

    result = guard.check(read, arguments)
    if seconds < 0:
        assert result == PolicyDecision.allow(approval_ref="LIMITED")
    else:
        assert (result.allowed, result.rule, result.approval_ref) == (False, "permission", "")
    assert guard.check(read, arguments).rule == "permission"
    assert guard.check(read, other) == PolicyDecision.allow(approval_ref="OTHER")
    assert guard.check(read, other).rule == "permission"


def test_interactive_write_still_uses_static_approval_first() -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",), approvals=(LOGIN,)),
        clock=lambda: NOW,
        require_http_permissions=True,
    )
    arguments = {"url": LOGIN.url, "method": LOGIN.method}
    assert guard.check(SEND, arguments).rule == "permission"
    guard.grant_approval(replace(LOGIN, approval_ref="RUN", expires_at=NOW.isoformat()))
    assert guard.check(SEND, arguments) == PolicyDecision.allow(approval_ref="A-1")


@pytest.mark.parametrize("mutating", [False, True])
@pytest.mark.parametrize("host", ["[2001:db8::1]", "example.test"])
@pytest.mark.parametrize("approval_port, request_port", [("", ""), ("", ":80"), (":80", "")])
def test_approval_url_ports_and_denials_preserve_budget(
    mutating: bool, host: str, approval_port: str, request_port: str
) -> None:
    calls = []

    def handler(arguments, context):
        calls.append(arguments["url"])
        return "done"

    tool = replace(
        SEND,
        mutating=mutating,
        handler=handler,
        parameters={"type": "object", "properties": {"url": {"type": "string"}}},
    )
    registry = ToolRegistry()
    registry.register(tool)
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=(host,)), require_http_permissions=True)
    guard.grant_approval(Approval("URL", tool.name, "POST", f"http://{host}{approval_port}/a"))
    executor = DefaultToolExecutor(registry, guard, ToolLimits())

    def run(url):
        return executor.execute(
            ToolCall("c1", tool.name, {"url": url, "method": "POST"}), ToolContext("run", "c1")
        )

    for url, rule in [
        (f"http://{host}:81/a", "permission"),
        (f"http://{host}:invalid/a", "url_scope"),
        ("http://[2001:db8::1/a", "url_scope"),
    ]:
        result = run(url)
        assert (result.status, result.approval_ref) == (ToolStatus.BLOCKED, "")
        assert f"[{rule}]" in result.content
    assert calls == []

    target = f"http://{host}{request_port}/a"
    result = run(target)
    assert (result.status, result.approval_ref) == (ToolStatus.OK, "URL")
    assert run(target).status is ToolStatus.BLOCKED
    assert calls == [target]


@pytest.mark.parametrize(
    "invalid_url",
    ["http://[2001:db8::1/a", "http://[2001:db8::1]:bad/a", "http://[2001:db8::1]invalid:80/a"],
)
def test_invalid_interactive_approval_url_blocks_without_using_other_budget(invalid_url) -> None:
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("[2001:db8::1]",)), require_http_permissions=True
    )
    url = "http://[2001:db8::1]/a"
    guard.grant_http_permission(Approval("VALID", SEND.name, "GET", url))
    guard.grant_http_permission(Approval("INVALID", SEND.name, "GET", invalid_url))
    # The matching HEAD record shares the valid GET record's one-call budget.
    guard.grant_http_permission(Approval("VALID", SEND.name, "HEAD", url))
    read = replace(SEND, mutating=False)

    result = guard.check(read, {"url": url, "method": "GET"})
    assert (result.allowed, result.rule, result.approval_ref) == (False, "permission", "")
    assert guard.check(read, {"url": url, "method": "HEAD"}) == PolicyDecision.allow("VALID")
    assert guard.check(read, {"url": url, "method": "HEAD"}).rule == "permission"
