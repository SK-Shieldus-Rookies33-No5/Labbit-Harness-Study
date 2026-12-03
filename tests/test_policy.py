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


def test_planner_get_grant_covers_its_path_with_any_query_and_spends_each_call() -> None:
    """A planner-approved GET binds scheme, host and path; query values may vary."""
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True,
    )
    read = ToolSpec(
        "http_request", "read", {"type": "object"}, lambda args, ctx: "",
        url_params=("url",),
    )
    path = "http://localhost/api/items/1"
    guard.grant_http_permission(Approval(
        "RUN-1", "http_request", "GET", path, max_calls=3,
    ))
    # Other paths, hosts and methods never match the grant and spend nothing.
    other_path = guard.check(read, {"url": path + "/edit?q=1", "method": "GET"})
    assert (other_path.rule, other_path.code) == ("permission", "PERMISSION_NOT_GRANTED")
    other_host = guard.check(read, {"url": "http://other.test/api/items/1?q=1", "method": "GET"})
    assert (other_host.rule, other_host.code) == ("url_scope", "SCOPE_URL_DENIED")
    other_method = guard.check(read, {"url": path + "?q=1", "method": "HEAD"})
    assert (other_method.rule, other_method.code) == ("permission", "PERMISSION_NOT_GRANTED")
    # Same path: differing query values pass, and each call spends one approved call.
    remaining = []
    for url in (path + "?view=private", path + "?view=private&extra=1", path):
        decision = guard.check(read, {"url": url, "method": "GET"})
        assert decision.allowed and decision.approval_ref == "RUN-1"
        remaining.append(decision.approval_remaining)
    assert remaining == [2, 1, 0]
    spent = guard.check(read, {"url": path + "?view=other", "method": "GET"})
    assert (spent.rule, spent.code) == ("permission", "PERMISSION_BUDGET_EXHAUSTED")
    url = path + "?view=private"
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
        assert result == PolicyDecision.allow(approval_ref="LIMITED", approval_remaining=0)
    else:
        assert (result.allowed, result.rule, result.approval_ref) == (False, "permission", "")
    assert guard.check(read, arguments).rule == "permission"
    assert guard.check(read, other) == PolicyDecision.allow(
        approval_ref="OTHER", approval_remaining=0
    )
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
    assert guard.check(SEND, arguments) == PolicyDecision.allow(
        approval_ref="A-1", approval_remaining=1
    )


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
        assert result.content.startswith(f"blocked by policy [{rule}")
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
    assert guard.check(read, {"url": url, "method": "HEAD"}) == PolicyDecision.allow(
        "VALID", approval_remaining=0
    )
    assert guard.check(read, {"url": url, "method": "HEAD"}).rule == "permission"


def _read_spec(**kwargs: Any) -> ToolSpec:
    parameters = {
        "type": "object",
        "properties": {"url": {"type": "string"}, "method": {"type": "string"}},
    }
    return ToolSpec(
        "http_request", "read", parameters, lambda args, ctx: "",
        url_params=("url",), **kwargs,
    )


def test_block_codes_distinguish_other_intent_exact_mismatch_budget() -> None:
    now = [NOW]
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)),
        clock=lambda: now[0],
        require_http_permissions=True,
    )
    guard.set_worker_intent_resolver({"worker-a": "intent-a", "worker-b": "intent-b"}.get)
    read = _read_spec()
    exact = "http://localhost/search"
    other = "http://localhost/private/b-only"
    guard.grant_http_permission(
        Approval("RUN-a", "http_request", "GET", exact, max_calls=1),
        intent_id="intent-a",
    )
    guard.grant_http_permission(
        Approval("RUN-b", "http_request", "GET", other, max_calls=1),
        intent_id="intent-b",
    )

    def check(url: str, worker: str = "worker-a") -> PolicyDecision:
        return guard.check(read, {"url": url, "method": "GET"}, worker_run_id=worker)

    scope = check("http://other.test/search")
    assert (scope.rule, scope.code) == ("url_scope", "SCOPE_URL_DENIED")
    missing = check("http://localhost/unlisted")
    assert (missing.rule, missing.code) == ("permission", "PERMISSION_NOT_GRANTED")
    foreign = check(other)
    assert (foreign.rule, foreign.code) == ("permission", "PERMISSION_OTHER_INTENT")
    # The denial never echoes the other intent's grant.
    assert "RUN-b" not in foreign.reason and other not in foreign.reason
    # Another intent's same-path grant still belongs to that intent, whatever the query.
    foreign_query = check(other + "?q=1")
    assert (foreign_query.rule, foreign_query.code) == ("permission", "PERMISSION_OTHER_INTENT")
    assert "RUN-b" not in foreign_query.reason and other not in foreign_query.reason
    # A query-varying GET to the approved path passes and spends the one approved call.
    query = check(exact + "?q=m1")
    assert query.allowed and query.approval_ref == "RUN-a"
    spent = check(exact)
    assert (spent.rule, spent.code) == ("permission", "PERMISSION_BUDGET_EXHAUSTED")
    assert "budget exhausted" in spent.reason

    # A query-bearing http_send POST stays bound to its own exact reviewed URL.
    own_post = "http://localhost/api/comments?view=one"
    foreign_post = "http://localhost/api/b-comments?view=one"
    guard.grant_approval(
        Approval("RUN-POST-EXACT-a", "http_send", "POST", own_post, max_calls=1),
        intent_id="intent-a",
    )
    guard.grant_approval(
        Approval("RUN-POST-EXACT-b", "http_send", "POST", foreign_post, max_calls=1),
        intent_id="intent-b",
    )

    def post(url: str, worker: str = "worker-a") -> PolicyDecision:
        return guard.check(SEND, {"url": url, "method": "POST"}, worker_run_id=worker)

    mismatch = post("http://localhost/api/comments?view=two")
    assert (mismatch.rule, mismatch.code) == ("permission", "PERMISSION_EXACT_URL_MISMATCH")
    assert "covers only its exact URL (query string included)" in mismatch.reason
    assert "POST approval" not in mismatch.reason  # the same branch serves PUT/PATCH/DELETE
    assert own_post not in mismatch.reason
    # Another intent's same-path exact POST grant is not disclosed as an exact-URL mismatch.
    hidden = post("http://localhost/api/b-comments?view=two")
    assert (hidden.rule, hidden.code) == ("permission", "PERMISSION_NOT_GRANTED")
    assert "RUN-POST-EXACT-b" not in hidden.reason and foreign_post not in hidden.reason
    # Paired allow cases: each intent still sends its own exact URL once.
    assert post(own_post).allowed
    assert post(foreign_post, worker="worker-b").allowed
    assert post(own_post).code == "PERMISSION_BUDGET_EXHAUSTED"

    guard.grant_http_permission(
        Approval(
            "RUN-c", "http_request", "GET", "http://localhost/old",
            expires_at=(NOW + timedelta(seconds=1)).isoformat(),
        ),
        intent_id="intent-a",
    )
    now[0] = NOW + timedelta(seconds=2)
    expired = check("http://localhost/old")
    assert (expired.rule, expired.code) == ("permission", "PERMISSION_EXPIRED")

    ledger = approval_guard(LOGIN)
    record = ledger.check(SEND, {"url": "http://localhost/other", "method": "POST"})
    assert (record.rule, record.code) == ("approval", "APPROVAL_RECORD_MISSING")
    login = {"url": "http://localhost/login", "method": "POST"}
    assert ledger.check(SEND, login).allowed and ledger.check(SEND, login).allowed
    exhausted = ledger.check(SEND, login)
    assert (exhausted.rule, exhausted.code) == ("approval", "PERMISSION_BUDGET_EXHAUSTED")
    stale = approval_guard(replace(LOGIN, expires_at=NOW.isoformat())).check(SEND, login)
    assert (stale.rule, stale.code) == ("approval", "PERMISSION_EXPIRED")
    # Backward compatible defaults for existing constructors.
    assert PolicyDecision.deny("x", "y").code == ""
    assert PolicyDecision(False, "x", "y").code == ""


def test_timeout_after_policy_does_not_refund_read_permission() -> None:
    from threading import Event

    release = Event()
    calls: list[str] = []

    def slow(arguments, context):
        calls.append(arguments["url"])
        release.wait(5)
        return "late"

    tool = replace(_read_spec(timeout_s=0.05), handler=slow)
    registry = ToolRegistry()
    registry.register(tool)
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True,
    )
    url = "http://localhost/slow"
    guard.grant_http_permission(
        Approval("RUN-slow", "http_request", "GET", url, max_calls=1),
    )
    executor = DefaultToolExecutor(registry, guard, ToolLimits())
    try:
        first = executor.execute(
            ToolCall("c1", "http_request", {"url": url, "method": "GET"}),
            ToolContext("run", "c1"),
        )
        assert first.status is ToolStatus.TIMEOUT
        assert first.approval_ref == "RUN-slow"
        retry = executor.execute(
            ToolCall("c2", "http_request", {"url": url, "method": "GET"}),
            ToolContext("run", "c2"),
        )
    finally:
        release.set()
    assert retry.status is ToolStatus.BLOCKED
    assert retry.content.startswith(
        "blocked by policy [permission:PERMISSION_BUDGET_EXHAUSTED]: "
    )
    assert calls == [url]


def test_blocked_result_renders_rule_and_code_outside_fence() -> None:
    from base_harness.context_compaction import _REASON_CODE
    from base_harness.loop.agent_loop import AgentLoop

    registry = ToolRegistry()
    registry.register(_read_spec())
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)), require_http_permissions=True,
    )
    executor = DefaultToolExecutor(registry, guard, ToolLimits())
    blocked = executor.execute(
        ToolCall("c1", "http_request", {"url": "http://localhost/x"}),
        ToolContext("run", "c1"),
    )
    assert blocked.status is ToolStatus.BLOCKED
    assert blocked.content.startswith(
        "blocked by policy [permission:PERMISSION_NOT_GRANTED]: "
    )
    # An uncoded rule keeps the legacy rendering.
    path_blocked = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("other.test",))), ToolLimits(),
    ).execute(
        ToolCall("c2", "http_request", {"url": "http://localhost/x"}), ToolContext("run", "c2")
    )
    assert path_blocked.content.startswith("blocked by policy [url_scope:SCOPE_URL_DENIED]: ")

    class _State:
        messages: list = []
        flagged: dict = {}
        boundary = "B0UNDARY"

    state = _State()
    AgentLoop._append_result(state, ToolCall("c1", "http_request", {}), blocked)
    content = state.messages[-1].content
    header, body = content.split("\n", 1)
    assert header == "[call_id=c1 status=blocked]"
    assert body.startswith("blocked by policy [permission:PERMISSION_NOT_GRANTED]")
    assert "UNTRUSTED_TOOL_OUTPUT" not in content
    match = _REASON_CODE.match(body)
    assert match and match[1] == "permission:PERMISSION_NOT_GRANTED"


def test_approval_remaining_decrements_for_read_and_mutating_without_exposing_ref() -> None:
    from base_harness.loop.agent_loop import AgentLoop

    read_tool = replace(_read_spec(), handler=lambda args, ctx: "read-body")
    write_tool = replace(
        SEND,
        parameters={
            "type": "object",
            "properties": {"url": {"type": "string"}, "method": {"type": "string"}},
        },
        handler=lambda args, ctx: "write-body",
    )
    registry = ToolRegistry()
    registry.register(read_tool)
    registry.register(write_tool)
    guard = DefaultPolicyGuard(
        PolicyConfig(allowed_hosts=("localhost",)),
        require_http_permissions=True,
    )
    read_url = "http://localhost/items"
    write_url = "http://localhost/submit"
    guard.grant_http_permission(
        Approval("RUN-SECRET-R", "http_request", "GET", read_url, max_calls=3)
    )
    guard.grant_approval(
        Approval("WRITE-SECRET-REF", "http_send", "POST", write_url, max_calls=2)
    )
    executor = DefaultToolExecutor(registry, guard, ToolLimits())

    # Another path is still rejected and spends nothing.
    mismatch = executor.execute(
        ToolCall("r0", "http_request", {"url": read_url + "/2?q=1", "method": "GET"}),
        ToolContext("run", "r0"),
    )
    assert mismatch.status is ToolStatus.BLOCKED
    assert mismatch.approval_remaining is None

    class _State:
        def __init__(self) -> None:
            self.messages: list = []
            self.flagged: dict = {}
            self.boundary = "B0UNDARY"

    state = _State()
    read_remaining = []
    for index in range(3):
        # A query-varying GET to the approved path spends the same approval.
        url = read_url + f"?q={index}" if index else read_url
        call = ToolCall(f"r{index + 1}", "http_request", {"url": url, "method": "GET"})
        res = executor.execute(call, ToolContext("run", call.id))
        assert res.status is ToolStatus.OK
        assert res.approval_ref == "RUN-SECRET-R"
        read_remaining.append(res.approval_remaining)
        AgentLoop._append_result(state, call, res)
        rendered = state.messages[-1].content
        lines = rendered.splitlines()
        assert lines[0] == f"[call_id={call.id} status=ok]"
        assert lines[1] == f"[warning: approval_remaining={res.approval_remaining}]"
        assert lines[2] == "<<<UNTRUSTED_TOOL_OUTPUT B0UNDARY>>>"
        assert "RUN-SECRET-R" not in rendered
    assert read_remaining == [2, 1, 0]
    exhausted_read = executor.execute(
        ToolCall("r4", "http_request", {"url": read_url, "method": "GET"}),
        ToolContext("run", "r4"),
    )
    assert exhausted_read.status is ToolStatus.BLOCKED
    assert exhausted_read.approval_remaining is None

    write_remaining = []
    for index in range(2):
        call = ToolCall(f"w{index + 1}", "http_send", {"url": write_url, "method": "POST"})
        res = executor.execute(call, ToolContext("run", call.id))
        assert res.status is ToolStatus.OK
        assert res.approval_ref == "WRITE-SECRET-REF"
        write_remaining.append(res.approval_remaining)
        AgentLoop._append_result(state, call, res)
        rendered = state.messages[-1].content
        lines = rendered.splitlines()
        assert lines[0] == f"[call_id={call.id} status=ok]"
        assert lines[1] == f"[warning: approval_remaining={res.approval_remaining}]"
        assert "WRITE-SECRET-REF" not in rendered
    assert write_remaining == [1, 0]
    exhausted_write = executor.execute(
        ToolCall("w3", "http_send", {"url": write_url, "method": "POST"}),
        ToolContext("run", "w3"),
    )
    assert exhausted_write.status is ToolStatus.BLOCKED
    assert exhausted_write.approval_remaining is None
