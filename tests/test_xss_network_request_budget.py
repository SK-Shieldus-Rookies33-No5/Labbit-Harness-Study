"""Browser routes and HTTP tools share one send-attempt budget."""

import sys
from concurrent.futures import ThreadPoolExecutor
from types import ModuleType, SimpleNamespace

import httpx
import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    NetworkRequestBudgetExceeded,
    _browser_route_block_reason,
    playwright_browser_observer,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def test_http_tool_reserves_only_before_a_unique_send() -> None:
    sent: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, text="ok", headers={"content-type": "text/plain"})

    budget = NetworkRequestBudget(1)
    store = TransactionStore()
    http = next(
        tool for tool in http_tools(
            store, ToolLimits(), transport=httpx.MockTransport(respond),
            network_budget=budget,
        )
        if tool.name == "http_request"
    )
    arguments = {"url": "https://site.test/view"}
    first = http.handler(arguments, ToolContext("run", "first"))
    duplicate = http.handler(arguments, ToolContext("run", "first"))
    denied = http.handler(arguments, ToolContext("run", "second"))
    assert first.is_error is False
    assert duplicate.is_error is True
    assert denied.is_error is True
    assert sent == ["https://site.test/view"]
    assert budget.snapshot() == {
        "limit": 1, "used": 1, "remaining": 0, "exhausted": True,
        "denied": 1, "by_source": {"http_tool": 1},
    }
    assert store.get("run", "second")["execution"]["error"] == (
        "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED"
    )


def test_budget_reservations_are_atomic_and_report_only_counts() -> None:
    budget = NetworkRequestBudget(9)
    with ThreadPoolExecutor(max_workers=12) as workers:
        accepted = list(workers.map(budget.reserve, ["http_tool"] * 100))
    assert sum(accepted) == 9
    assert budget.snapshot() == {
        "limit": 9,
        "used": 9,
        "remaining": 0,
        "exhausted": True,
        "denied": 91,
        "by_source": {"http_tool": 9},
    }
    with pytest.raises(ValueError):
        NetworkRequestBudget(True)
    with pytest.raises(ValueError):
        budget.reserve("private/URL")


def test_child_quotas_cannot_overspend_shared_budget_concurrently() -> None:
    shared = NetworkRequestBudget(2500)
    children = [NetworkRequestBudget(512, parent=shared) for _ in range(6)]

    def reserve_many(child: NetworkRequestBudget) -> int:
        return sum(child.reserve("browser") for _ in range(512))

    with ThreadPoolExecutor(max_workers=6) as workers:
        accepted = list(workers.map(reserve_many, children))

    assert sum(accepted) == shared.used == 2500
    assert all(child.used <= 512 for child in children)
    assert shared.denied == sum(child.denied for child in children)
    assert shared.snapshot()["by_source"] == {"browser": 2500}
    with pytest.raises(ValueError, match="root budget"):
        NetworkRequestBudget(1, parent=children[0])


def test_child_reports_the_ceiling_that_blocked_its_request() -> None:
    shared = NetworkRequestBudget(2500)
    child = NetworkRequestBudget(512, parent=shared)
    for _ in range(2500):
        assert shared.reserve("browser")
    assert not child.reserve("browser")
    error = NetworkRequestBudgetExceeded(child)
    assert (error.limit, error.used, error.denied) == (2500, 2500, 1)


def test_browser_only_spends_budget_on_allowed_outbound_requests() -> None:
    display_url = "https://site.test/view?item=1"
    budget = NetworkRequestBudget(3)
    assert budget.reserve("http_tool") is True
    request = BrowserObservationRequest(
        display_url=display_url,
        probe_id="__xss_probe_123456789abc",
        observed_value="example",
        policy=PolicyConfig(
            allowed_hosts=("site.test",),
            allowed_url_paths=("/view", "/assets/app.js"),
        ),
        exact_display_or_queryless_get=True,
        network_budget=budget,
    )
    origin = ("https", "site.test", 443)
    def route_reason(target, method, resource, seen):
        return _browser_route_block_reason(
            request, target, method, origin, resource, seen
        )
    assert route_reason(display_url, "GET", "document", 1) is None
    assert route_reason("https://outside.test/a.js", "GET", "script", 2) == "other_origin"
    assert route_reason("https://site.test/assets/app.js", "GET", "script", 3) is None
    assert route_reason(display_url, "GET", "document", 4) == "network_budget_exhausted"
    assert budget.snapshot() == {
        "limit": 3,
        "used": 3,
        "remaining": 0,
        "exhausted": True,
        "denied": 1,
        "by_source": {"http_tool": 1, "browser": 2},
    }
    assert "network_budget=" not in repr(request)
    error = NetworkRequestBudgetExceeded(budget)
    assert error.reason_code == "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED"
    assert (error.limit, error.used, error.denied) == (3, 3, 1)
    assert "site.test" not in str(error)


def test_browser_local_request_cap_does_not_consume_shared_budget() -> None:
    budget = NetworkRequestBudget(2)
    request = BrowserObservationRequest(
        display_url="https://site.test/view",
        probe_id="__xss_probe_123456789abc",
        observed_value="example",
        policy=PolicyConfig(allowed_hosts=("site.test",)),
        max_requests=1,
        network_budget=budget,
    )
    assert _browser_route_block_reason(
        request, request.display_url, "GET", ("https", "site.test", 443),
        "document", 2,
    ) == "request_limit"
    assert budget.snapshot()["used"] == 0


def test_browser_reload_cannot_send_after_shared_budget_expires(monkeypatch) -> None:
    """The real observer's route callback must abort the second navigation."""
    routes: list[str] = []

    class Route:
        def __init__(self, url: str) -> None:
            self.request = SimpleNamespace(
                url=url, method="GET", resource_type="document", headers={}
            )
            self.aborted = False

        def abort(self) -> None:
            self.aborted = True

        def continue_(self, **kwargs) -> None:
            del kwargs

    class Response:
        status = 200

        @staticmethod
        def header_value(name: str) -> str:
            assert name == "content-type"
            return "text/html"

    class Page:
        url = "https://site.test/view"

        def __init__(self, context) -> None:
            self.context = context

        def add_init_script(self, *, script: str) -> None:
            assert script

        def goto(self, url: str, **kwargs):
            del kwargs
            route = Route(url)
            self.context.callback(route)
            routes.append("aborted" if route.aborted else "sent")
            if route.aborted:
                raise RuntimeError("navigation aborted")
            return Response()

        def reload(self, **kwargs):
            return self.goto(self.url, **kwargs)

        @staticmethod
        def wait_for_timeout(milliseconds: int) -> None:
            assert milliseconds >= 1000

        @staticmethod
        def evaluate(script: str, arguments):
            assert script and arguments
            return "__harness_probe_absent__", "__harness_probe_absent__", False, False

    class Context:
        def route(self, pattern: str, callback) -> None:
            assert pattern == "**/*"
            self.callback = callback

        def route_web_socket(self, pattern: str, callback) -> None:
            assert pattern == "**/*" and callback

        def new_page(self):
            return Page(self)

        def close(self) -> None:
            pass

    class Browser:
        def new_context(self, **kwargs):
            assert kwargs["service_workers"] == "block"
            return Context()

        def close(self) -> None:
            pass

    class Playwright:
        def __enter__(self):
            self.chromium = SimpleNamespace(launch=lambda **kwargs: Browser())
            return self

        def __exit__(self, *args) -> None:
            del args

    fake_package = ModuleType("playwright")
    fake_sync = ModuleType("playwright.sync_api")
    fake_sync.sync_playwright = Playwright
    monkeypatch.setitem(sys.modules, "playwright", fake_package)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync)
    budget = NetworkRequestBudget(1)
    request = BrowserObservationRequest(
        display_url="https://site.test/view",
        probe_id="__xss_probe_123456789abc",
        observed_value="example",
        policy=PolicyConfig(allowed_hosts=("site.test",)),
        network_budget=budget,
        timeout_s=5,
    )
    with pytest.raises(NetworkRequestBudgetExceeded) as raised:
        playwright_browser_observer(request)
    assert (raised.value.limit, raised.value.used, raised.value.denied) == (1, 1, 1)
    assert routes == ["sent", "aborted"]
