"""Run-local browser observation is an explicit, narrowly scoped capability."""

from __future__ import annotations

import json

import pytest

from base_harness.app import Harness, _run_xss_browser_configuration
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.planner import PlannerError
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    _browser_block_reason,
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
