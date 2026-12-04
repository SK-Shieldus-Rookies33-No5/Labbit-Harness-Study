"""Run-local browser observation is an explicit, narrowly scoped capability."""

from __future__ import annotations

import dataclasses
import json

import pytest

from base_harness.app import (
    Harness,
    _run_xss_browser_configuration,
    _xss_http_get_scope_check,
)
from base_harness.config import Approval, HarnessConfig, PolicyConfig, ToolLimits
from base_harness.model import ScriptedClient
from base_harness.planner import PlannerError
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    _browser_block_reason,
)
from base_harness.types import (
    ObjectiveSpec,
    ScopeSpec,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolSpec,
    ToolStatus,
)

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


def test_http_get_execution_uses_exact_xss_query_names() -> None:
    metadata = {
        "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
        "xss_static_paths": json.dumps(["/assets/app.js"]),
        "xss_repeat_safe_query_paths": json.dumps([
            {"path": "/api/search", "parameter_names": ["keyword"]},
        ]),
    }
    spec = _spec(metadata=metadata, urls=("https://example.test:8443/",))
    configured = _run_xss_browser_configuration(spec, BASE_POLICY, lambda _: _result())
    assert configured is not None
    check = _xss_http_get_scope_check(spec, configured[0])
    assert check("https://example.test:8443/")
    assert check("https://example.test:8443/assets/app.js")
    assert check("https://example.test:8443/api/search?keyword=marker")
    for url in (
        "https://example.test:8443/api/search?action=delete",
        "https://example.test:8443/api/search?keyword=x&keyword=y",
        "https://example.test:8443/api/search?key%77ord=x",
        "https://example.test:8443/api/search?keyword=x;action=delete",
        "https://example.test:8443/other?keyword=x",
        "https://outside.test/api/search?keyword=x",
    ):
        assert not check(url)

    dispatched: list[str] = []
    registry = ToolRegistry()
    registry.register(ToolSpec(
        "http_request", "synthetic GET", {
            "type": "object", "properties": {
                "url": {"type": "string"}, "method": {"type": "string"},
            }, "required": ["url"], "additionalProperties": False,
        },
        lambda args, _ctx: (dispatched.append(args["url"]), ToolOutput("sent"))[1],
        url_params=("url",),
    ))
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(BASE_POLICY), ToolLimits(),
        http_request_url_check=check,
    )
    denied = executor.execute(
        ToolCall("bad", "http_request", {
            "url": "https://example.test:8443/api/search?action=delete", "method": "GET",
        }), ToolContext("run", "bad"),
    )
    assert denied.status is ToolStatus.BLOCKED and dispatched == []
    allowed = executor.execute(
        ToolCall("ok", "http_request", {
            "url": "https://example.test:8443/api/search?keyword=marker", "method": "GET",
        }), ToolContext("run", "ok"),
    )
    assert allowed.status is ToolStatus.OK and len(dispatched) == 1


def test_admin_browser_run_can_read_customer_only_with_exact_get_approval() -> None:
    admin = "https://bank.example:8443/console/inquiries"
    customer = "https://bank.example/support"
    policy = PolicyConfig(allowed_hosts=("bank.example:443", "bank.example:8443"))
    spec = _spec(
        metadata={
            "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
            "xss_customer_get_targets": json.dumps([customer]),
        }, urls=(admin,),
    )
    configured = _run_xss_browser_configuration(spec, policy, lambda _: _result())
    assert configured is not None
    assert not _xss_http_get_scope_check(spec, configured[0])(customer)
    check = _xss_http_get_scope_check(
        spec, configured[0], additional_http_policy=policy,
    )
    assert check(customer)
    for url in (
        customer + "?hidden=1", "https://bank.example/other",
        "https://evil.example/support",
        "https://bank.example/support%2Fother", "https://bank.example:8443/other",
    ):
        assert not check(url)
    dispatched = []
    registry = ToolRegistry()
    registry.register(ToolSpec(
        "http_request", "synthetic GET", {
            "type": "object", "properties": {"url": {"type": "string"}},
            "required": ["url"], "additionalProperties": False,
        },
        lambda args, _ctx: (dispatched.append(args["url"]), ToolOutput("sent"))[1],
        url_params=("url",),
    ))
    guard = DefaultPolicyGuard(policy, require_http_permissions=True)
    executor = DefaultToolExecutor(
        registry, guard, ToolLimits(), http_request_url_check=check,
    )
    call = ToolCall("customer", "http_request", {"url": customer})
    assert executor.execute(call, ToolContext("run", "customer")).status is ToolStatus.BLOCKED
    guard.grant_approval(Approval("customer-read", "http_request", "GET", customer))
    assert executor.execute(call, ToolContext("run", "customer")).status is ToolStatus.OK
    assert dispatched == [customer]


def test_customer_get_origin_metadata_cannot_grant_unlisted_paths() -> None:
    admin = "https://bank.example:8443/console/inquiries"
    customer = "https://bank.example/support"
    policy = PolicyConfig(allowed_hosts=("bank.example:443", "bank.example:8443"))
    configured = _run_xss_browser_configuration(
        _spec(urls=(admin,), metadata={
            "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
        }), policy, lambda _: _result(),
    )
    assert configured is not None
    for declared in (
        {"xss_customer_get_origin": "https://bank.example"},
        {"xss_customer_get_targets": json.dumps([customer + "?token=one"])},
        {"xss_customer_get_targets": json.dumps([customer, "https://evil.example/"])},
        {"xss_customer_get_targets": json.dumps([admin])},
        {"xss_customer_get_targets": json.dumps([customer, customer])},
    ):
        spec = _spec(urls=(admin,), metadata={
            "xss_browser": "enabled", "xss_repeat_safe_get": "confirmed", **declared,
        })
        check = _xss_http_get_scope_check(
            spec, configured[0], additional_http_policy=policy,
        )
        assert not check("https://bank.example/other")
        if "xss_customer_get_targets" in declared:
            assert not check(customer)


def test_local_signer_status_requires_separate_run_and_server_opt_in(monkeypatch) -> None:
    seen: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result()

    base = {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed"}
    urls = ("https://bank.example.test/",)
    policy = PolicyConfig(allowed_hosts=("bank.example.test",))
    monkeypatch.delenv("HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED", raising=False)
    requested = _spec(metadata={**base, "xss_local_signer_status": "enabled"}, urls=urls)
    with pytest.raises(PlannerError, match="server opt-in"):
        _run_xss_browser_configuration(requested, policy, observer)

    monkeypatch.setenv("HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED", "1")
    configured = _run_xss_browser_configuration(requested, policy, observer)
    assert configured is not None
    browser_policy, bounded = configured
    assert browser_policy.allowed_hosts == ("bank.example.test:443",)
    assert browser_policy.url_scope_error(
        "url", "http://127.0.0.1:18443/status?nonce=1234567890abcdef"
    ) is not None
    bounded(BrowserObservationRequest(
        display_url=urls[0] + "#/support/notices",
        probe_id="__xss_probe_123456789abc", observed_value="marker", policy=policy,
    ))
    assert seen[-1].local_signer_status is True

    ordinary = _run_xss_browser_configuration(_spec(metadata=base, urls=urls), policy, observer)
    assert ordinary is not None
    ordinary[1](BrowserObservationRequest(
        display_url=urls[0] + "#/support/notices",
        probe_id="__xss_probe_123456789abc", observed_value="marker", policy=policy,
        local_signer_status=True,
    ))
    assert seen[-1].local_signer_status is False


def test_browser_configuration_is_run_local_and_network_confined() -> None:
    seen: list[BrowserObservationRequest] = []

    def fake_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result()

    spec = _spec(metadata={
        "xss_browser": "enabled",
        "xss_repeat_safe_get": "confirmed",
        "xss_static_paths": json.dumps(["/assets/app.js", "/assets/app.css"]),
        "xss_repeat_safe_query_paths": json.dumps([
            {"path": "/exam16/noticelist.php", "parameter_names": ["keyword"]},
            {"path": "/api/notices/search", "parameter_names": ["keyword"]},
        ]),
        "xss_versioned_font_paths": json.dumps([
            "/fonts/fontawesome-webfont.woff2?v=4.7.0"
        ]),
        "xss_external_static_origins": json.dumps([
            "https://fonts.googleapis.com", "https://fonts.gstatic.com",
        ]),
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
    assert observed.external_static_origins == (
        "https://fonts.googleapis.com", "https://fonts.gstatic.com",
    )
    assert observed.exact_display_or_queryless_get is True
    assert observed.record_blocked_requests is True
    assert observed.repeat_safe_read_paths == ()
    assert observed.repeat_safe_query_rules == (
        ("/exam16/noticelist.php", ("keyword",)),
        ("/api/notices/search", ("keyword",)),
    )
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
        observed, "https://example.test:8443/api/notices/search?keyword=x", "GET", origin, "fetch"
    ) is None
    assert _browser_block_reason(
        observed, "https://example.test:8443/api/notices/search?action=delete",
        "GET", origin, "fetch",
    ) == "query_not_allowed"
    for query in ("keyword=x&keyword=y", "key%77ord=x", "keyword=x;action=delete"):
        assert _browser_block_reason(
            observed, f"https://example.test:8443/api/notices/search?{query}",
            "GET", origin, "fetch",
        ) == "query_not_allowed"
    assert _browser_block_reason(
        observed, "https://example.test:8443/exam16/noticelist.php?action=delete",
        "GET", origin, "document",
    ) == "query_not_allowed"
    assert _browser_block_reason(
        observed, "https://example.test:8443/exam16/noticelist.php?keyword=x",
        "GET", origin, "document",
    ) is None
    assert _browser_block_reason(
        observed, "https://example.test:8443/api/notices/search?keyword=x", "POST", origin, "fetch"
    ) == "non_read_method"
    assert _browser_block_reason(
        observed, "https://example.test:8443/api/other?keyword=x", "GET", origin, "fetch"
    ) == "query_not_allowed"
    assert _browser_block_reason(
        observed, "https://other.test:8443/api/notices/search?keyword=x", "GET", origin, "fetch"
    ) == "other_origin"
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
        observed, "https://fonts.gstatic.com/font.woff2", "GET", origin, "font"
    ) is None
    assert _browser_block_reason(
        observed, "https://fonts.gstatic.com/script.js", "GET", origin, "script"
    ) == "other_origin"
    assert _browser_block_reason(
        observed, "https://fonts.gstatic.com/font.woff2", "POST", origin, "font"
    ) == "non_read_method"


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


def test_display_query_needs_declared_parameter_before_observer_runs() -> None:
    seen: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result()

    target = "https://example.test:8443/search"
    metadata = {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed"}
    spec = _spec(metadata=metadata, urls=(target,))
    _, bounded = _run_xss_browser_configuration(spec, BASE_POLICY, observer)  # type: ignore[misc]
    unsafe = BrowserObservationRequest(
        display_url=target + "?action=delete", probe_id="__xss_probe_123456789012",
        observed_value="probe", policy=PolicyConfig(),
    )
    with pytest.raises(ValueError, match="approved parameter"):
        bounded(unsafe)
    assert seen == []

    metadata["xss_repeat_safe_query_paths"] = json.dumps([
        {"path": "/search", "parameter_names": ["keyword"]},
    ])
    spec = _spec(metadata=metadata, urls=(target,))
    _, bounded = _run_xss_browser_configuration(spec, BASE_POLICY, observer)  # type: ignore[misc]
    with pytest.raises(ValueError, match="approved parameter"):
        bounded(unsafe)
    assert bounded(dataclasses.replace(unsafe, display_url=target + "?keyword=x")) == _result()
    assert len(seen) == 1


@pytest.mark.parametrize("metadata", [
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_static_paths": json.dumps(["/api/accounts"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_repeat_safe_query_paths": json.dumps([
         {"path": "/api/../accounts", "parameter_names": ["q"]},
     ])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_repeat_safe_query_paths": json.dumps([
         {"path": "/api/search?all=1", "parameter_names": ["q"]},
     ])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_repeat_safe_query_paths": json.dumps(["/api/search"])},
    {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed",
     "xss_repeat_safe_query_paths": json.dumps([
         {"path": "/api/search", "parameter_names": ["*"]},
     ])},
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
