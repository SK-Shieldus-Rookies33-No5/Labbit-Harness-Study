"""Run-local browser observation is an explicit, narrowly scoped capability."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from base_harness.app import Harness, _run_xss_browser_configuration
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.planner import PlannerError
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    _browser_block_reason,
    _recovery_static_request,
    playwright_browser_observer,
)
from base_harness.types import ObjectiveSpec, ScopeSpec

TARGET = "https://example.test:8443/exam16/noticelist.php?keyword=1"
BASE_POLICY = PolicyConfig(allowed_hosts=("example.test:8443",))


def _spec(*, metadata: dict[str, str] | None = None, urls: tuple[str, ...] = (TARGET,)):
    return ObjectiveSpec(
        "Check reflected XSS",
        scope=ScopeSpec(target_urls=urls),
        metadata=metadata or {},
    )


def _result() -> BrowserObservationResult:
    return BrowserObservationResult(False, "unknown", False, False, False, False,
                                    None, None, None)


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
