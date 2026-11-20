"""Browser login registration and request scope without a live browser."""

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.common import browser_login as module
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

ORIGIN = "https://bank.test"
LOGIN = ORIGIN + "/auth/login/password"
POLICY = PolicyConfig(allowed_hosts=("bank.test",))


def test_browser_route_allows_same_origin_reads_and_only_one_login_endpoint() -> None:
    allowed = module._allowed_request
    assert allowed("GET", ORIGIN + "/security/e2e-keys", ORIGIN, LOGIN, POLICY)
    assert allowed("POST", LOGIN, ORIGIN, LOGIN, POLICY)
    assert not allowed("POST", ORIGIN + "/auth/other", ORIGIN, LOGIN, POLICY)
    assert not allowed("GET", "https://other.test/", ORIGIN, LOGIN, POLICY)


def test_browser_login_registers_token_without_returning_it(monkeypatch) -> None:
    store = AuthContextStore()
    monkeypatch.setattr(module, "_browser_login", lambda args, policy, timeout: "private-token")
    tool = module.browser_login_tool(store, POLICY)
    args = {"url": LOGIN, "context_id": "test", "method": "POST"}
    output = tool.handler(args, ToolContext("run", "call"))
    assert not output.is_error
    assert "private-token" not in output.content
    assert "run-test" in output.content
    assert store.inject("run-test", ORIGIN + "/inquiries", {}) == {
        "Authorization": "Bearer private-token"
    }
    assert tool.mutating and tool.url_params == ("url",)


def test_browser_login_reports_failure_stage_without_leaking_exception_text(monkeypatch) -> None:
    def missing_dependency(args, policy, timeout):
        raise module.BrowserLoginError("dependency", "Playwright is not installed")

    monkeypatch.setattr(module, "_browser_login", missing_dependency)
    tool = module.browser_login_tool(AuthContextStore(), POLICY)
    output = tool.handler({"url": LOGIN, "context_id": "test"}, ToolContext("run", "call"))
    assert output.is_error
    assert "dependency: Playwright is not installed" in output.content

    def unsafe_exception(args, policy, timeout):
        raise RuntimeError("password=private-secret")

    monkeypatch.setattr(module, "_browser_login", unsafe_exception)
    output = tool.handler({"url": LOGIN, "context_id": "test"}, ToolContext("run", "call"))
    assert "unexpected_error: RuntimeError" in output.content
    assert "private-secret" not in output.content


def test_browser_login_is_in_run_catalog_and_requires_post_approval() -> None:
    tools = default_tools(
        TransactionStore(), ToolLimits(), auth_store=AuthContextStore(),
        browser_login_policy=POLICY,
    )
    tool = next(item for item in tools if item.name == "browser_login")
    args = {"url": LOGIN, "method": "POST"}
    guard = DefaultPolicyGuard(POLICY)
    assert not guard.check(tool, args).allowed
    guard.grant_approval(
        Approval("test", "browser_login", "POST", LOGIN, max_calls=1)
    )
    assert guard.check(tool, args).allowed
