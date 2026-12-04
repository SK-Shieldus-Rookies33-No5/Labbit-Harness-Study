"""Synthetic cookie transfer proof never sends collector or session data."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.xss.browser_runtime import BrowserObservationRequest
from base_harness.tools.builtin.xss.canary_transfer import (
    CANARY_COLLECTOR_ORIGIN,
    CANARY_COOKIE_NAME,
    CanaryTransferRequest,
    _add_browser_cookies,
    _CanaryRouteGate,
    _classify_gate,
    _validate,
    canary_transfer_script,
    observe_canary_transfer,
)

NONCE = "a" * 32
TARGET = "https://site.test/search?keyword=test"
PROBE = "https://site.test/search?keyword=probe"
POLICY = PolicyConfig(
    allowed_hosts=("site.test:443",),
    allowed_url_paths=("/search", "/static/app.js", "/fonts/font.woff2"),
    repeat_safe_get_targets=("https://site.test/search",),
)


@pytest.mark.parametrize(
    ("reviewed_get", "baseline_url", "probe_url", "allowed"),
    [
        ("https://site.test:443/search", TARGET, PROBE, True),
        (
            "https://site.test/search",
            "https://site.test:443/search?keyword=test",
            "https://site.test:443/search?keyword=probe",
            True,
        ),
        ("https://site.test:444/search", TARGET, PROBE, False),
        ("https://site.test/other", TARGET, PROBE, False),
        ("https://other.test/search", TARGET, PROBE, False),
    ],
)
def test_canary_repeat_safe_get_normalizes_default_port_only(
    reviewed_get: str, baseline_url: str, probe_url: str, allowed: bool,
) -> None:
    request = CanaryTransferRequest(
        baseline_url=baseline_url,
        probe_url=probe_url,
        policy=replace(POLICY, repeat_safe_get_targets=(reviewed_get,)),
    )
    if allowed:
        _validate(request)
    else:
        with pytest.raises(ValueError, match="same-path GET URLs"):
            _validate(request)


class FakeRoute:
    def __init__(
        self,
        url: str,
        *,
        method: str = "GET",
        resource_type: str = "image",
        headers: dict[str, str] | None = None,
    ):
        self.request = SimpleNamespace(
            url=url, method=method, resource_type=resource_type, headers=headers or {}
        )
        self.aborted = False
        self.continued = False
        self.continue_kwargs: dict[str, object] = {}

    def abort(self) -> None:
        self.aborted = True

    def continue_(self, **kwargs) -> None:
        self.continued = True
        self.continue_kwargs = kwargs


def _request() -> BrowserObservationRequest:
    return BrowserObservationRequest(
        display_url=PROBE,
        probe_id="__xss_canary_probe",
        observed_value="",
        policy=POLICY,
        exact_display_or_queryless_get=True,
    )


def test_script_selects_only_synthetic_cookie_and_fixed_collector() -> None:
    script = canary_transfer_script()
    assert f"startsWith('{CANARY_COOKIE_NAME}=')" in script
    assert f"{CANARY_COLLECTOR_ORIGIN}/collect?proof=" in script
    assert "PHPSESSID" not in script
    assert "fetch(" not in script


def test_exact_canary_request_is_observed_but_never_sent() -> None:
    gate = _CanaryRouteGate(NONCE, 10)
    gate.phase = "probe"
    route = FakeRoute(f"{CANARY_COLLECTOR_ORIGIN}/collect?proof={NONCE}")
    gate.handle(route, _request())
    assert route.aborted and not route.continued
    assert gate.seen == {"baseline": False, "probe": True, "reload": False}
    assert gate.blocked_requests == 0


@pytest.mark.parametrize(
    ("url", "method", "resource_type"),
    [
        (f"{CANARY_COLLECTOR_ORIGIN}/collect?proof=wrong", "GET", "image"),
        (f"{CANARY_COLLECTOR_ORIGIN}/collect?proof={NONCE}&extra=1", "GET", "image"),
        (f"{CANARY_COLLECTOR_ORIGIN}/collect?proof=PHPSESSID%3Dsecret", "GET", "image"),
        (f"{CANARY_COLLECTOR_ORIGIN}/collect?proof={NONCE}", "POST", "image"),
        (f"{CANARY_COLLECTOR_ORIGIN}/collect?proof={NONCE}", "GET", "fetch"),
    ],
)
def test_wrong_collector_requests_are_aborted_without_proof(
    url: str, method: str, resource_type: str
) -> None:
    gate = _CanaryRouteGate(NONCE, 10)
    route = FakeRoute(url, method=method, resource_type=resource_type)
    gate.handle(route, _request())
    assert route.aborted and not route.continued
    assert not any(gate.seen.values())
    assert gate.blocked_requests == 1


def test_other_requests_remain_under_browser_policy() -> None:
    gate = _CanaryRouteGate(NONCE, 10)
    allowed = FakeRoute("https://site.test/static/app.js", resource_type="script")
    gate.handle(allowed, _request())
    assert allowed.continued and not allowed.aborted
    outside = FakeRoute("https://other.test/collect?proof=secret")
    gate.handle(outside, _request())
    assert outside.aborted and not outside.continued
    assert gate.blocked_requests == 1


def test_canary_allows_only_the_exact_verified_query_document() -> None:
    gate = _CanaryRouteGate(NONCE, 10)
    exact = FakeRoute(PROBE, resource_type="document")
    gate.handle(exact, _request())
    assert exact.continued and not exact.aborted

    for url in (
        PROBE + "&other=1",
        "https://site.test/search?other=probe",
        "https://site.test/search?keyword=different",
    ):
        other = FakeRoute(url, resource_type="document")
        gate.handle(other, _request())
        assert other.aborted and not other.continued

    same_url_subresource = FakeRoute(PROBE, resource_type="fetch")
    gate.handle(same_url_subresource, _request())
    assert same_url_subresource.aborted and not same_url_subresource.continued
    assert gate.blocked_requests == 4


def test_canary_observer_spends_shared_budget_only_on_sent_requests() -> None:
    budget = NetworkRequestBudget(1)
    gate = _CanaryRouteGate(NONCE, 10, budget)
    collector = FakeRoute(f"{CANARY_COLLECTOR_ORIGIN}/collect?proof={NONCE}")
    gate.handle(collector, _request())
    first = FakeRoute("https://site.test/static/app.js", resource_type="script")
    gate.handle(first, _request())
    denied = FakeRoute("https://site.test/static/app.js", resource_type="script")
    gate.handle(denied, _request())
    assert collector.aborted and not collector.continued
    assert first.continued and not first.aborted
    assert denied.aborted and not denied.continued
    assert budget.snapshot() == {
        "limit": 1, "used": 1, "remaining": 0, "exhausted": True,
        "denied": 1, "by_source": {"browser": 1},
    }


def test_exact_versioned_font_and_external_static_scope_strip_auth() -> None:
    request = BrowserObservationRequest(
        display_url=PROBE,
        probe_id="__xss_canary_probe",
        observed_value="",
        policy=POLICY,
        auth_headers={"Authorization": "Bearer secret", "Cookie": "PHPSESSID=private"},
        exact_display_or_queryless_get=True,
        versioned_font_paths=("/fonts/font.woff2?v=4.7.0",),
        external_static_origins=("https://fonts.test",),
    )
    gate = _CanaryRouteGate(NONCE, 10)
    font = FakeRoute("https://site.test/fonts/font.woff2?v=4.7.0", resource_type="font")
    gate.handle(font, request)
    assert font.continued and not font.aborted
    css = FakeRoute(
        "https://fonts.test/style.css",
        resource_type="stylesheet",
        headers={
            "Authorization": "Bearer secret",
            "Cookie": "PHPSESSID=private",
            "Referer": PROBE,
            "Accept": "text/css",
        },
    )
    gate.handle(css, request)
    assert css.continued and not css.aborted
    assert css.continue_kwargs == {"headers": {"Accept": "text/css"}}
    other = FakeRoute("https://other.test/style.css", resource_type="stylesheet")
    gate.handle(other, request)
    assert other.aborted and not other.continued


def test_static_exception_validation_is_exact() -> None:
    _validate(
        CanaryTransferRequest(
            baseline_url=TARGET,
            probe_url=PROBE,
            policy=POLICY,
            external_static_origins=("https://fonts.test",),
            versioned_font_paths=("/fonts/font.woff2?v=4.7.0",),
        )
    )
    for origin in ("http://fonts.test", "https://fonts.test/path", "https://site.test"):
        with pytest.raises(ValueError):
            _validate(
                CanaryTransferRequest(
                    baseline_url=TARGET,
                    probe_url=PROBE,
                    policy=POLICY,
                    external_static_origins=(origin,),
                )
            )
    for font in (
        "/fonts/font.woff2?v=evil",
        "/fonts/font.woff2?v=4.7.0&token=x",
        "/static/app.js?v=4.7.0",
        "/fonts/missing.woff2?v=4.7.0",
    ):
        with pytest.raises(ValueError):
            _validate(
                CanaryTransferRequest(
                    baseline_url=TARGET,
                    probe_url=PROBE,
                    policy=POLICY,
                    versioned_font_paths=(font,),
                )
            )


def test_classification_requires_clean_baseline_and_repeat_proof() -> None:
    gate = _CanaryRouteGate(NONCE, 10)
    assert _classify_gate(gate) == "NOT_OBSERVED"
    gate.seen["probe"] = True
    assert _classify_gate(gate) == "INCONCLUSIVE"
    gate.seen["reload"] = True
    assert _classify_gate(gate) == "OBSERVED"
    gate.seen["baseline"] = True
    assert _classify_gate(gate) == "INCONCLUSIVE"
    gate.seen["baseline"] = False
    gate.blocked_requests = 1
    assert _classify_gate(gate) == "INCONCLUSIVE"


def test_browser_cookie_is_synthetic_and_result_contract_carries_no_value() -> None:
    class Context:
        added: list[dict[str, object]] = []

        def add_cookies(self, items):
            self.added = items

    context = Context()
    request = CanaryTransferRequest(
        baseline_url=TARGET,
        probe_url=PROBE,
        policy=POLICY,
        auth_headers={"Cookie": "PHPSESSID=private_session"},
    )
    _validate(request)
    _add_browser_cookies(context, request, NONCE)
    assert {item["name"] for item in context.added} == {"PHPSESSID", CANARY_COOKIE_NAME}
    auth_cookie = next(item for item in context.added if item["name"] == "PHPSESSID")
    assert auth_cookie["httpOnly"] is True
    canary = next(item for item in context.added if item["name"] == CANARY_COOKIE_NAME)
    assert canary["value"] == NONCE
    assert canary["httpOnly"] is False
    assert "private_session" not in repr(request)


def test_rejects_out_of_scope_or_dynamic_browser_exception() -> None:
    with pytest.raises(ValueError):
        _validate(
            CanaryTransferRequest(
                baseline_url=TARGET,
                probe_url="https://other.test/search?keyword=probe",
                policy=POLICY,
            )
        )


def test_full_observer_uses_three_fresh_pages_and_never_sends_collector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector_routes: list[FakeRoute] = []

    class Page:
        def __init__(self, context):
            self.context = context
            self.url = "about:blank"

        def goto(self, target, **_kwargs):
            navigation = FakeRoute(target, resource_type="document")
            self.context.handler(navigation)
            assert navigation.continued
            if target == PROBE:
                collector = FakeRoute(f"{CANARY_COLLECTOR_ORIGIN}/collect?proof={NONCE}")
                self.context.handler(collector)
                collector_routes.append(collector)
            self.url = target
            return SimpleNamespace(status=200, header_value=lambda _name: "text/html")

        def wait_for_timeout(self, _milliseconds):
            pass

        def close(self):
            self.context.closed_pages += 1

    class Context:
        def __init__(self):
            self.pages = 0
            self.closed_pages = 0
            self.handler = None

        def add_cookies(self, _items):
            pass

        def route_web_socket(self, _pattern, _handler):
            pass

        def unroute(self, _pattern):
            self.handler = None

        def route(self, _pattern, handler):
            self.handler = handler

        def new_page(self):
            self.pages += 1
            return Page(self)

        def close(self):
            pass

    class Browser:
        def __init__(self):
            self.context = Context()

        def new_context(self, **_kwargs):
            return self.context

        def close(self):
            pass

    browser = Browser()

    class Playwright:
        chromium = SimpleNamespace(launch=lambda **_kwargs: browser)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

    monkeypatch.setattr("playwright.sync_api.sync_playwright", lambda: Playwright())
    result = observe_canary_transfer(
        CanaryTransferRequest(baseline_url=TARGET, probe_url=PROBE, policy=POLICY),
        token_factory=lambda: NONCE,
    )
    assert result.status == "OBSERVED"
    assert browser.context.pages == browser.context.closed_pages == 3
    assert len(collector_routes) == 2
    assert all(route.aborted and not route.continued for route in collector_routes)
    with pytest.raises(ValueError):
        _validate(
            CanaryTransferRequest(
                baseline_url=TARGET,
                probe_url=PROBE,
                policy=POLICY,
                repeat_safe_read_paths=("/api/status",),
            )
        )
