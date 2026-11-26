"""Run-local browser observation is an explicit, narrowly scoped capability."""

from __future__ import annotations

import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from base_harness.app import Harness, _run_xss_browser_configuration, _XssLinkedGetScope
from base_harness.config import Approval, HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.planner import PlannerError
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    NetworkRequestBudgetExceeded,
    _browser_block_reason,
    _opaque_browser_budget_group_id,
    _recoverable_external_static_url,
    _recovery_static_request,
    playwright_browser_observer,
)
from base_harness.types import ObjectiveSpec, RunConstraints, ScopeSpec, XssInputCandidate

TARGET = "https://example.test:8443/exam16/noticelist.php?keyword=1"
BASE_POLICY = PolicyConfig(allowed_hosts=("example.test:8443",))


def _spec(
    *, metadata: dict[str, str] | None = None, urls: tuple[str, ...] = (TARGET,),
    constraints: RunConstraints | None = None,
):
    return ObjectiveSpec(
        "Check reflected XSS",
        scope=ScopeSpec(target_urls=urls),
        metadata=metadata or {},
        constraints=constraints or RunConstraints(),
    )


def _result() -> BrowserObservationResult:
    return BrowserObservationResult(False, "unknown", False, False, False, False,
                                    None, None, None)


def _linked_scope(
    html: str = '<a href="/exam17/noticeview.php?board_id=17">detail</a>',
) -> _XssLinkedGetScope:
    gate = _XssLinkedGetScope(
        BASE_POLICY,
        ("https://example.test:8443/exam16/noticelist.php",),
    )
    gate.observe_candidates(
        (XssInputCandidate(
            candidate_id="input_0123456789abcdef",
            method="GET",
            url="https://example.test:8443/exam17/noticeview.php",
            location="query",
            parameter="board_id",
            requires_approval=False,
            evidence_call_ids=("seed",),
            observed_in=("html_link",),
            discovered_by=("http_html",),
        ),),
        {"seed": {
            "request": {
                "method": "GET",
                "url": TARGET,
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "text/html"}],
                "body": {
                    "state": "captured",
                    "truncated": False,
                    "text": html,
                },
            },
            "execution": {"error": None, "timeout": False},
        }},
    )
    return gate


def test_linked_browser_target_requires_observed_anchor_and_exact_get_approval() -> None:
    linked = "https://example.test:8443/exam17/noticeview.php"
    gate = _linked_scope()
    assert not gate.is_approved(linked)
    gate.grant_approved_get(Approval("one", "http_request", "GET", linked, 1))
    assert not gate.is_approved(linked)
    gate.grant_approved_get(Approval("other", "http_request", "GET", linked + "-other", 2))
    assert not gate.is_approved(linked)
    gate.grant_approved_get(Approval("post", "http_request", "POST", linked, 2))
    assert not gate.is_approved(linked)
    gate.grant_approved_get(Approval("ok", "http_request", "GET", linked, 2))
    assert gate.is_approved(linked)
    assert not gate.is_approved("https://example.test:8443/exam17/other.php")
    assert not gate.is_approved("https://other.test:8443/exam17/noticeview.php")

    absent = _linked_scope("<p>등록된 게시물이 없습니다</p>")
    absent.grant_approved_get(Approval("unused", "http_request", "GET", linked, 2))
    assert not absent.is_approved(linked)


def test_later_observed_linked_path_can_receive_exact_get_approval() -> None:
    base = "https://example.test:8443/exam17"
    candidates = tuple(
        XssInputCandidate(
            candidate_id=f"input_{index:016x}",
            method="GET",
            url=f"{base}/noticeview{index}.php",
            location="query",
            parameter="board_id",
            requires_approval=False,
            evidence_call_ids=("seed",),
            observed_in=("html_link",),
            discovered_by=("http_html",),
        )
        for index in range(1, 22)
    )
    html = "".join(
        f'<a href="/exam17/noticeview{index}.php?board_id=17">detail</a>'
        for index in range(1, 22)
    )
    gate = _XssLinkedGetScope(
        BASE_POLICY, ("https://example.test:8443/exam16/noticelist.php",)
    )
    gate.observe_candidates(candidates, {"seed": {
        "request": {"method": "GET", "url": TARGET},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "truncated": False, "text": html},
        },
        "execution": {"error": None, "timeout": False},
    }})
    later = f"{base}/noticeview21.php"
    assert not gate.is_approved(later)
    gate.grant_approved_get(Approval("wrong", "http_request", "GET", later + "-other", 2))
    assert not gate.is_approved(later)
    gate.grant_approved_get(Approval("exact", "http_request", "GET", later, 2))
    assert gate.is_approved(later)
    assert not gate.is_approved(f"{base}/noticeview22.php")


def test_browser_observer_adds_only_current_approved_linked_path() -> None:
    linked = "https://example.test:8443/exam17/noticeview.php"
    gate = _linked_scope()
    seen: list[BrowserObservationRequest] = []

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result()

    spec = _spec(metadata={
        "xss_browser": "enabled",
        "xss_repeat_safe_get": "confirmed",
    })
    _, observer = _run_xss_browser_configuration(
        spec, BASE_POLICY, fake_observer, linked_target_approved=gate.is_approved
    )
    request = BrowserObservationRequest(
        linked + "?board_id=17",
        "__xss_probe_123456789012",
        "probe",
        BASE_POLICY,
    )
    with pytest.raises(ValueError, match="exact linked GET approval"):
        observer(request)
    assert seen == []

    gate.grant_approved_get(Approval("ok", "http_request", "GET", linked, 2))
    observer(request)
    assert seen[0].policy.allowed_url_paths == (
        "/exam16/noticelist.php", "/exam17/noticeview.php"
    )
    assert seen[0].policy.repeat_safe_get_targets == (
        "https://example.test:8443/exam16/noticelist.php", linked
    )
    origin = ("https", "example.test", 8443)
    assert _browser_block_reason(
        seen[0], linked + "?board_id=17", "GET", origin, "document"
    ) is None
    assert _browser_block_reason(
        seen[0], "https://example.test:8443/exam17/other.php", "GET", origin, "document"
    ) == "path_not_allowed"
    assert _browser_block_reason(
        seen[0], linked + "?board_id=17", "POST", origin, "document"
    ) == "non_read_method"


def test_browser_configuration_is_run_local_and_network_confined() -> None:
    seen: list[BrowserObservationRequest] = []

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result()

    spec = _spec(metadata={
        "xss_browser": "enabled",
        "xss_repeat_safe_get": "confirmed",
        "xss_static_paths": json.dumps(["/assets/app.js", "/assets/app.css"]),
        "xss_versioned_font_paths": json.dumps([
            "/fonts/fontawesome-webfont.woff2?v=4.7.0"
        ]),
        "xss_external_static_origins": json.dumps(["https://fonts.googleapis.com"]),
    })
    configured = _run_xss_browser_configuration(spec, BASE_POLICY, fake_observer)
    assert configured is not None
    policy, observer = configured
    assert policy.allowed_hosts == ("example.test:8443",)
    assert policy.allowed_url_paths == (
        "/exam16/noticelist.php", "/assets/app.js", "/assets/app.css",
        "/fonts/fontawesome-webfont.woff2",
    )
    assert policy.repeat_safe_get_targets == (
        "https://example.test:8443/exam16/noticelist.php",
    )

    request = BrowserObservationRequest(
        display_url=TARGET, probe_id="__xss_probe_123456789012", observed_value="probe",
        policy=PolicyConfig(),
    )
    assert observer(request) == _result()
    observed = seen[0]
    assert observed.policy == policy
    assert observed.external_static_origins == ("https://fonts.googleapis.com",)
    assert observed.exact_display_or_queryless_get is True
    assert observed.record_blocked_requests is True
    assert observed.repeat_safe_read_paths == observed.repeat_safe_query_paths == ()
    assert observed.versioned_font_paths == (
        "/fonts/fontawesome-webfont.woff2?v=4.7.0",
    )
    assert observed.network_budget is not None
    assert observed.network_budget.limit == 2000
    origin = ("https", "example.test", 8443)
    assert _browser_block_reason(
        observed, "https://example.test:8443/assets/app.js", "GET", origin, "script"
    ) is None
    assert _browser_block_reason(
        observed, "https://example.test:8443/other.js", "GET", origin, "script"
    ) == "path_not_allowed"
    assert _browser_block_reason(
        observed, "https://example.test:8443/assets/app.js?v=1", "GET", origin, "script"
    ) == "query_not_allowed"
    assert _browser_block_reason(
        observed, "https://example.test:8443/fonts/fontawesome-webfont.woff2?v=4.7.0",
        "GET", origin, "font",
    ) is None
    assert _browser_block_reason(
        observed, "https://example.test:8443/fonts/fontawesome-webfont.woff2?v=4.7.1",
        "GET", origin, "font",
    ) == "query_not_allowed"
    assert _browser_block_reason(
        observed, "https://example.test:8443/fonts/fontawesome-webfont.woff2?v=4.7.0",
        "GET", origin, "script",
    ) == "query_not_allowed"
    assert _browser_block_reason(
        observed, "https://fonts.googleapis.com/css", "GET", origin, "stylesheet"
    ) is None
    assert _browser_block_reason(
        observed, "https://fonts.googleapis.com/script.js", "GET", origin, "script"
    ) == "other_origin"
    assert _browser_block_reason(
        observed, "https://fonts.googleapis.com/css?session_id=private",
        "GET", origin, "stylesheet",
    ) == "other_origin"


def test_browser_auto_recovers_only_observed_same_origin_static_gets() -> None:
    seen: list[BrowserObservationRequest] = []

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        if len(seen) == 1:
            return BrowserObservationResult(
                True, "undetermined", False, False, False, True,
                None, None, None, requests_seen=3, blocked_requests=2,
                recovery_static_paths=("/assets/app.js", "/api/logout", "/outside.js?v=1"),
                recovery_versioned_font_paths=("/fonts/site.woff2?v=1.2",),
            )
        return BrowserObservationResult(
            True, "text", False, False, False, True,
            None, None, None, requests_seen=4,
        )

    spec = _spec(metadata={
        "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
        "xss_auto_static_recovery": "enabled",
    })
    _, observer = _run_xss_browser_configuration(spec, BASE_POLICY, fake_observer)
    result = observer(BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
    ))
    assert result.blocked_requests == 0
    assert len(seen) == 2
    assert seen[0].policy.allowed_url_paths == ("/exam16/noticelist.php",)
    assert seen[1].policy.allowed_url_paths == (
        "/exam16/noticelist.php", "/assets/app.js",
    )
    assert seen[1].versioned_font_paths == ()
    assert seen[0].network_budget is seen[1].network_budget
    assert seen[0].network_budget is not None


def test_busy_early_candidate_cannot_spend_late_candidates_browser_quota() -> None:
    seen: list[BrowserObservationRequest] = []

    def busy_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        assert request.network_budget is not None
        seen.append(request)
        # A page with many allowed static assets consumes the full per-load
        # request allowance. The fifth observation for one candidate fails.
        for _ in range(request.max_requests):
            if not request.network_budget.reserve("browser"):
                raise NetworkRequestBudgetExceeded(request.network_budget)
        return _result()

    metadata = {
        "xss_browser": "enabled",
        "xss_repeat_safe_get": "confirmed",
        "xss_auto_static_recovery": "enabled",
        "xss_browser_requests_per_candidate": "512",
    }
    spec = _spec(metadata=metadata, constraints=RunConstraints(max_total_intents=2))
    _, observer = _run_xss_browser_configuration(spec, BASE_POLICY, busy_observer)
    first_id = _opaque_browser_budget_group_id("worker-1")
    late_id = _opaque_browser_budget_group_id("worker-2")
    assert first_id != late_id
    assert first_id == _opaque_browser_budget_group_id("worker-1")

    first = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "first", BASE_POLICY,
        max_requests=128, budget_group_id=first_id,
    )
    for _ in range(4):
        observer(first)
    assert all(request.network_budget is seen[0].network_budget for request in seen)
    assert seen[0].network_budget.used == 512
    with pytest.raises(NetworkRequestBudgetExceeded) as exhausted:
        observer(first)
    assert exhausted.value.limit == exhausted.value.used == 512

    late = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "late", BASE_POLICY,
        max_requests=128, budget_group_id=late_id,
    )
    observer(late)
    assert seen[-1].network_budget is not seen[0].network_budget
    assert seen[-1].network_budget.used == 128
    assert seen[0].network_budget.used + seen[-1].network_budget.used <= 1024

    extra = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "extra", BASE_POLICY,
        max_requests=128, budget_group_id="third-candidate",
    )
    with pytest.raises(NetworkRequestBudgetExceeded) as no_group_slot:
        observer(extra)
    assert no_group_slot.value.limit == 0


def test_browser_configuration_enforces_2500_shared_request_limit() -> None:
    seen: list[BrowserObservationRequest] = []

    def busy_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        assert request.network_budget is not None
        seen.append(request)
        for _ in range(request.max_requests):
            if not request.network_budget.reserve("browser"):
                raise NetworkRequestBudgetExceeded(request.network_budget)
        return _result()

    spec = _spec(
        metadata={
            "xss_browser": "enabled",
            "xss_repeat_safe_get": "confirmed",
        },
        constraints=RunConstraints(max_total_intents=6),
    )
    _, observer = _run_xss_browser_configuration(spec, BASE_POLICY, busy_observer)
    for group in range(5):
        request = BrowserObservationRequest(
            TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
            max_requests=100, budget_group_id=f"worker-{group}",
        )
        for _ in range(5):
            observer(request)

    assert sum(seen[group * 5].network_budget.used for group in range(5)) == 2500
    sixth = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
        max_requests=1, budget_group_id="worker-5",
    )
    with pytest.raises(NetworkRequestBudgetExceeded) as exhausted:
        observer(sixth)
    assert (exhausted.value.limit, exhausted.value.used) == (2500, 2500)
    assert seen[-1].network_budget.used == 0


def test_browser_candidate_budget_applies_without_static_recovery() -> None:
    seen: list[BrowserObservationRequest] = []

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        assert request.network_budget is not None
        assert request.network_budget.reserve("browser")
        return _result()

    spec = _spec(metadata={
        "xss_browser": "enabled",
        "xss_repeat_safe_get": "confirmed",
        "xss_browser_requests_per_candidate": "128",
    })
    _, observer = _run_xss_browser_configuration(spec, BASE_POLICY, fake_observer)
    request = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
        budget_group_id="current-candidate",
    )
    observer(request)
    assert seen[0].network_budget.limit == 128
    assert seen[0].network_budget.used == 1
    with pytest.raises(ValueError, match="already has a network budget"):
        observer(replace(request, network_budget=seen[0].network_budget))


def test_browser_auto_recovers_exact_numeric_version_font() -> None:
    seen: list[BrowserObservationRequest] = []

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        if len(seen) == 1:
            return BrowserObservationResult(
                True, "undetermined", False, False, False, True,
                None, None, None, requests_seen=3, blocked_requests=1,
                recovery_static_paths=("/fonts/site.woff2",),
                recovery_versioned_font_paths=("/fonts/site.woff2?v=1.2",),
            )
        return BrowserObservationResult(
            True, "text", False, False, False, True,
            None, None, None, requests_seen=4,
        )

    spec = _spec(metadata={
        "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
        "xss_auto_static_recovery": "enabled",
    })
    _, observer = _run_xss_browser_configuration(spec, BASE_POLICY, fake_observer)
    observer(BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
    ))
    assert seen[1].versioned_font_paths == ("/fonts/site.woff2?v=1.2",)


def test_external_css_and_font_are_learned_only_from_this_browser_baseline() -> None:
    css = "https://fonts.googleapis.com/css2?family=Example"
    font = "https://fonts.gstatic.com/s/example.woff2"
    seen: list[BrowserObservationRequest] = []

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        if css not in request.external_static_urls:
            missing = css
        elif font not in request.external_static_urls:
            missing = font
        else:
            missing = ""
        return BrowserObservationResult(
            True, "text", False, False, False, True,
            None, None, None, requests_seen=4,
            blocked_requests=int(bool(missing)),
            recovery_external_static_urls=(missing,) if missing else (),
        )

    spec = _spec(metadata={
        "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
        "xss_auto_static_recovery": "enabled",
    })
    _, observer = _run_xss_browser_configuration(spec, BASE_POLICY, fake_observer)
    base = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
        baseline_control=True, recovery_group_id="pair-1",
    )
    assert observer(base).blocked_requests == 0
    assert [request.external_static_urls for request in seen] == [
        (), (css,), (css, font),
    ]
    assert observer(BrowserObservationRequest(
        TARGET, base.probe_id, "probe", BASE_POLICY,
        recovery_group_id="pair-1",
    )).blocked_requests == 0
    assert seen[-1].external_static_urls == (css, font)

    # A different pair's probe cannot teach the browser a new external origin.
    other = BrowserObservationRequest(
        TARGET, base.probe_id, "probe", BASE_POLICY,
        recovery_group_id="pair-2",
    )
    assert observer(other).blocked_requests == 1
    assert seen[-1].external_static_urls == ()


def test_external_font_dependency_gets_a_final_clean_browser_load() -> None:
    css = "https://fonts.googleapis.com/css2?family=Example"
    font = "https://fonts.gstatic.com/s/example.woff2"
    seen: list[BrowserObservationRequest] = []

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        if "/assets/app.css" not in request.policy.allowed_url_paths:
            return BrowserObservationResult(
                True, "text", False, False, False, True,
                None, None, None, requests_seen=4, blocked_requests=1,
                recovery_static_paths=("/assets/app.css",),
            )
        if css not in request.external_static_urls:
            return BrowserObservationResult(
                True, "text", False, False, False, True,
                None, None, None, requests_seen=4, blocked_requests=1,
                recovery_external_static_urls=(css,),
            )
        if font not in request.external_static_urls:
            return BrowserObservationResult(
                True, "text", False, False, False, True,
                None, None, None, requests_seen=4, blocked_requests=1,
                recovery_external_static_urls=(font,),
            )
        return BrowserObservationResult(
            True, "text", False, False, False, True,
            None, None, None, requests_seen=4,
        )

    spec = _spec(metadata={
        "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
        "xss_auto_static_recovery": "enabled",
    })
    _, observer = _run_xss_browser_configuration(spec, BASE_POLICY, fake_observer)
    baseline = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
        baseline_control=True, recovery_group_id="pair-1", timeout_s=30,
    )
    result = observer(baseline)
    assert result.blocked_requests == 0
    assert len(seen) == 4
    assert seen[-1].external_static_urls == (css, font)


def test_recovered_external_static_url_never_expands_to_active_resources() -> None:
    css = "https://fonts.googleapis.com/css2?family=Example"
    request = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
        external_static_urls=(css,),
    )
    origin = ("https", "example.test", 8443)
    assert _browser_block_reason(request, css, "GET", origin, "stylesheet") is None
    for method, kind in (("POST", "stylesheet"), ("GET", "script"), ("GET", "image")):
        assert _browser_block_reason(request, css, method, origin, kind) is not None
    assert _browser_block_reason(
        request, "https://fonts.googleapis.com/css2?family=Other", "GET",
        origin, "stylesheet",
    ) == "other_origin"
    for url in (
        "http://fonts.googleapis.com/style.css",
        "https://127.0.0.1/style.css",
        "https://fonts.googleapis.com/style.css?x=__xss_probe_123456789012",
        "https://fonts.googleapis.com/style.css?session_id=private",
        "https://fonts.googleapis.com/style.css;sid=private",
    ):
        assert _recoverable_external_static_url(
            url, "GET", "stylesheet", request.probe_id
        ) is None


def test_concurrent_browser_retries_after_another_worker_recovers_assets() -> None:
    started = threading.Event()
    release = threading.Event()
    outcomes: dict[str, int] = {}

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        blocked = "/assets/app.js" not in request.policy.allowed_url_paths
        if threading.current_thread().name == "stale-worker" and blocked:
            started.set()
            assert release.wait(3)
        return BrowserObservationResult(
            True, "text", False, False, False, True,
            None, None, None, requests_seen=2, blocked_requests=int(blocked),
            recovery_static_paths=("/assets/app.js",) if blocked else (),
        )

    spec = _spec(metadata={
        "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
        "xss_auto_static_recovery": "enabled",
    })
    _, observer = _run_xss_browser_configuration(spec, BASE_POLICY, fake_observer)
    request = BrowserObservationRequest(
        TARGET, "__xss_probe_123456789012", "probe", BASE_POLICY,
    )

    def run(name: str) -> None:
        outcomes[name] = observer(request).blocked_requests

    stale = threading.Thread(target=run, args=("stale",), name="stale-worker")
    fresh = threading.Thread(target=run, args=("fresh",), name="fresh-worker")
    stale.start()
    assert started.wait(3)
    fresh.start()
    fresh.join(3)
    assert not fresh.is_alive()
    release.set()
    stale.join(3)
    assert not stale.is_alive()
    assert outcomes == {"fresh": 0, "stale": 0}


@pytest.mark.parametrize("url,method,kind,reason,expected", [
    ("https://example.test:8443/assets/app.js", "GET", "script", "path_not_allowed",
     ("/assets/app.js", "")),
    ("https://example.test:8443/img/favicon.ico", "GET", "other",
     "path_not_allowed", ("/img/favicon.ico", "")),
    ("https://example.test:8443/assets/app.js", "GET", "image",
     "path_not_allowed", None),
    ("https://example.test:8443/fonts/site.woff2?v=1.2", "GET", "font",
     "query_not_allowed", ("/fonts/site.woff2", "/fonts/site.woff2?v=1.2")),
    ("https://other.test/assets/app.js", "GET", "script", "other_origin", None),
    ("https://example.test:8443/assets/app.js", "POST", "script", "path_not_allowed", None),
    ("https://example.test:8443/assets/app.js?token=secret", "GET", "script",
     "query_not_allowed", None),
    ("https://example.test:8443/api/logout", "GET", "fetch", "path_not_allowed", None),
    ("https://example.test:8443/a/../assets/app.js", "GET", "script",
     "path_not_allowed", None),
])
def test_static_recovery_candidates_are_narrow(url, method, kind, reason, expected) -> None:
    assert _recovery_static_request(
        url, method, kind, ("https", "example.test", 8443), reason
    ) == expected


def test_browser_auto_recovery_loads_real_static_script() -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True, channel="chrome")
        except Exception:
            if not Path(playwright.chromium.executable_path).exists():
                pytest.skip("local Chrome and Playwright Chromium are unavailable")
            browser = playwright.chromium.launch(headless=True)
        browser.close()

    requests: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            requests.append(self.path)
            if self.path == "/assets/app.js":
                body = b"window.__xss_probe_123456789012 = 1;"
                content_type = "text/javascript"
            else:
                body = (
                    b'<html><head><link rel="icon" href="data:,">'
                    b'<script src="/assets/app.js"></script></head><body>fixture</body></html>'
                )
                content_type = "text/html"
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{server.server_port}/search?q=hello"
        policy = PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_port}",))
        spec = _spec(
            urls=(target,), metadata={
                "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
                "xss_auto_static_recovery": "enabled",
            },
        )
        _, observer = _run_xss_browser_configuration(
            spec, policy, playwright_browser_observer
        )
        result = observer(BrowserObservationRequest(
            target, "__xss_probe_123456789012", "probe", policy, timeout_s=20,
        ))
        assert result.blocked_requests == 0
        assert result.probe_executed is True
        assert result.reproduced_after_reload is True
        assert requests.count("/assets/app.js") == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_tools_require_opt_in_and_repeat_safety(tmp_path) -> None:
    def fake_observer(_request: BrowserObservationRequest) -> BrowserObservationResult:
        return _result()

    harness = Harness(
        HarnessConfig(log_dir=tmp_path, policy=BASE_POLICY),
        model=ScriptedClient([]), xss_browser_observer=fake_observer,
    )
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    def registry(spec: ObjectiveSpec):
        engine = harness._build_engine(
            spec, run_dir, planner_model=None, revalidator=None, exporter=None
        )
        return engine._worker._registry

    assert "xss_browser_probe" not in registry(_spec()).names()
    enabled = _spec(metadata={
        "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
    })
    names = registry(enabled).names()
    assert "xss_browser_probe" in names
    assert "xss_verify_reflected" in names
    with pytest.raises(PlannerError, match="repeat-safe"):
        registry(_spec(metadata={"xss_browser": "enabled"}))


@pytest.mark.parametrize("metadata", [
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_static_paths": json.dumps(["/api/accounts"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_static_paths": json.dumps(["/assets/../app.js"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_static_paths": json.dumps(["/assets/app.js?token=x"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_external_static_origins": json.dumps(["https://example.test:8443"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_versioned_font_paths": json.dumps(["/fonts/font.woff2?v=4.7.0&x=1"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_versioned_font_paths": json.dumps(["/fonts/../font.woff2?v=4.7.0"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_versioned_font_paths": json.dumps(["/assets/app.js?v=4.7.0"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_versioned_font_paths": json.dumps([
         "/fonts/font.woff2?v=4.7.0" for _ in range(17)
     ])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_browser_requests_per_candidate": "127"},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_browser_requests_per_candidate": "2001"},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_browser_requests_per_candidate": "512.0"},
])
def test_browser_configuration_rejects_widening_metadata(metadata) -> None:
    with pytest.raises(PlannerError):
        _run_xss_browser_configuration(_spec(metadata=metadata), BASE_POLICY, lambda _: _result())


def test_browser_configuration_rejects_multiple_origins_or_missing_observer() -> None:
    metadata = {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed"}
    with pytest.raises(PlannerError, match="observer"):
        _run_xss_browser_configuration(_spec(metadata=metadata), BASE_POLICY, None)
    with pytest.raises(PlannerError, match="one exact origin"):
        _run_xss_browser_configuration(
            _spec(metadata=metadata, urls=(TARGET, "https://other.test:8443/search")),
            PolicyConfig(allowed_hosts=("example.test:8443", "other.test:8443")),
            lambda _: _result(),
        )
