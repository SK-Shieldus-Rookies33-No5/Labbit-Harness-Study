"""Run-local browser observation is an explicit, narrowly scoped capability."""

from __future__ import annotations

import dataclasses
import json

import pytest

import base_harness.app as app_module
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
    # The server default is on since bee2ae1; "0" is the server opt-out.
    monkeypatch.setenv("HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED", "0")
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


# --------------------------------------------------------------------------- xss_scope_mode
# Contract (owner: app.py composition root): an absent or "exact" xss_scope_mode keeps the
# exact-GET list on every http_request of the run; "origin" hands http_request back to the run
# guard and widens the XSS checks and the browser to the one target origin, never beyond it.
ROOT = "https://example.test:8443/"
ENABLED = {"xss_browser": "enabled", "xss_repeat_safe_get": "confirmed"}
ORIGIN_MODE = {**ENABLED, "xss_scope_mode": "origin"}
SAME_ORIGIN_ROUTES = (
    "https://example.test:8443/assets/app.js",
    "https://example.test:8443/assets/index-D4f8a1c2.js",
    "https://example.test:8443/api/accounts",
)
# Refused by the XSS check in every mode.
OUTSIDE_ORIGIN = (
    "https://outside.test/assets/app.js",              # other host
    "https://outside.test:8443/api/accounts",          # other host, same port
    "https://example.test:9443/api/accounts",          # other port
    "https://example.test/api/accounts",               # default port, not the target's
    "http://example.test:8443/api/accounts",           # other scheme
    "https://example.test:8443.outside.test/",         # look-alike host
    "https://user:pw@example.test:8443/api/accounts",  # userinfo
    "https://example.test:8443@outside.test/",         # userinfo hiding the host
    "https://example.test:8443/api/acc\nounts",        # control characters
    "https://example.test:8443/api/accounts\t",
    "https://example.test:8443/api/acc ounts",
    "https://example.test:8443/api/accounts\x7f",
    "https://example.test:8443/api/accounts#frag",     # fragment off the declared target
    "https://example.test:8443/api/../admin",          # dot segments
    "https://example.test:8443/api/./accounts",
    "https://example.test:8443/api/%2e%2e/admin",      # encoded dot segments
    "https://example.test:8443/api/%2E%2E/admin",
    "https://example.test:8443/api/.%2e/admin",
    "https://example.test:8443/api/%2e/accounts",
    "https://example.test:8443/api/..;/admin",         # dot segment with a path parameter
    "https://example.test:8443/api/..%2fadmin",        # encoded separators
    "https://example.test:8443/api/..%2Fadmin",
    "https://example.test:8443/api%2faccounts",
    "https://example.test:8443/api/..%5cadmin",
    "https://example.test:8443/api%5Caccounts",
    "https://example.test:8443/api/%252e%252e/admin",  # double encoding
    "https://example.test:8443/api/accounts%00",       # encoded control byte
    "https://example.test:8443/api/acc%0aounts",
    "https://example.test:8443/api/acc%zzounts",       # malformed escape
    "https://example.test:8443/api//accounts",         # empty segment
    "https://example.test:8443//outside.test/app.js",
    "https://example.test:8443/api/*",
    "https://example.test:8443/api\\accounts",
    "https://example.test:8443/api/accounts?",
    "https://example.test:8443/" + "a" * 2048,
    "http://127.0.0.1:8443/api/accounts",
    "http://169.254.169.254/latest/meta-data/",
    "file:///etc/passwd",
    "",
)


def _run_tooling(tmp_path, monkeypatch, spec, policy=BASE_POLICY):
    """Build a real run and return its executor (over a synthetic http_request), the
    dispatched URLs, and the keyword arguments the run passed to default_tools."""
    wiring: dict = {}
    real_default_tools = app_module.default_tools

    def capture(*args, **kwargs):
        if "xss_repeat_safe_target_check" in kwargs:
            wiring.update(kwargs)
        return real_default_tools(*args, **kwargs)

    monkeypatch.setattr(app_module, "default_tools", capture)
    harness = Harness(
        HarnessConfig(log_dir=tmp_path, policy=policy),
        model=ScriptedClient([]), xss_browser_observer=lambda _request: _result(),
    )
    run_dir = tmp_path / "run"
    run_dir.mkdir(exist_ok=True)
    engine = harness._build_engine(
        spec, run_dir, planner_model=None, revalidator=None, exporter=None
    )
    dispatched: list[str] = []
    registry = ToolRegistry()
    registry.register(ToolSpec(
        "http_request", "synthetic request", {
            "type": "object", "properties": {
                "url": {"type": "string"}, "method": {"type": "string"},
            }, "required": ["url"], "additionalProperties": False,
        },
        lambda args, _ctx: (dispatched.append(args["url"]), ToolOutput("sent"))[1],
        url_params=("url",),
    ))
    return engine._worker._executor.with_catalog(registry), dispatched, wiring


def _get(executor, url: str):
    return executor.execute(
        ToolCall("call", "http_request", {"url": url, "method": "GET"}),
        ToolContext("run", "call"),
    )


@pytest.mark.parametrize("metadata", [ENABLED, {**ENABLED, "xss_scope_mode": "exact"}])
def test_exact_scope_mode_is_the_default_and_keeps_the_exact_get_list(
    tmp_path, monkeypatch, metadata,
) -> None:
    spec = _spec(metadata=metadata, urls=(ROOT,))
    executor, dispatched, wiring = _run_tooling(tmp_path, monkeypatch, spec)
    for url in SAME_ORIGIN_ROUTES:
        blocked = _get(executor, url)
        assert blocked.status is ToolStatus.BLOCKED
        assert "XSS exact GET scope" in blocked.content
        assert not wiring["xss_repeat_safe_target_check"](url)
        assert not wiring["param_discover_url_check"](url)
    assert dispatched == []
    assert _get(executor, ROOT).status is ToolStatus.OK and dispatched == [ROOT]
    assert wiring["xss_repeat_safe_target_check"](ROOT)
    assert wiring["xss_admin_browser_observer"] is not None
    assert wiring["xss_admin_http_policy"] is not None
    browser_policy = wiring["xss_browser_policy"]
    assert browser_policy.allowed_hosts == ("example.test:8443",)
    assert browser_policy.allowed_url_paths == ("/",)
    assert browser_policy.url_scope_error("url", SAME_ORIGIN_ROUTES[0]) is not None
    # The explicit default builds exactly what an absent key builds.
    assert _run_xss_browser_configuration(spec, BASE_POLICY, lambda _: _result())[0] == (
        _run_xss_browser_configuration(
            _spec(metadata=ENABLED, urls=(ROOT,)), BASE_POLICY, lambda _: _result()
        )[0]
    )


@pytest.mark.parametrize("mode", ["Origin", "ORIGIN", "host", "any", "*", "", " origin", "exact "])
def test_unknown_scope_mode_is_refused_before_any_tool_exists(tmp_path, monkeypatch, mode) -> None:
    spec = _spec(metadata={**ENABLED, "xss_scope_mode": mode}, urls=(ROOT,))
    with pytest.raises(PlannerError, match="xss_scope_mode"):
        _run_xss_browser_configuration(spec, BASE_POLICY, lambda _: _result())
    with pytest.raises(PlannerError, match="xss_scope_mode"):
        _run_tooling(tmp_path, monkeypatch, spec)
    # Not enabling the browser does not make an unknown mode acceptable.
    with pytest.raises(PlannerError, match="xss_scope_mode"):
        _run_tooling(
            tmp_path, monkeypatch, _spec(metadata={"xss_scope_mode": mode}, urls=(ROOT,))
        )
    # The check itself denies everything, including the declared target, rather than widen.
    valid = _run_xss_browser_configuration(
        _spec(metadata=ENABLED, urls=(ROOT,)), BASE_POLICY, lambda _: _result()
    )
    assert valid is not None
    check = _xss_http_get_scope_check(spec, valid[0])
    assert not check(ROOT) and not any(check(url) for url in SAME_ORIGIN_ROUTES)


def test_origin_scope_mode_leaves_http_request_to_the_run_guard(tmp_path, monkeypatch) -> None:
    spec = _spec(metadata=ORIGIN_MODE, urls=(ROOT,))
    executor, dispatched, _ = _run_tooling(tmp_path, monkeypatch, spec)
    allowed = (ROOT, *SAME_ORIGIN_ROUTES, "https://example.test:8443/api/accounts?id=2")
    for url in allowed:
        outcome = _get(executor, url)
        assert outcome.status is ToolStatus.OK, (url, outcome.content)
    assert dispatched == list(allowed)
    for url in (
        "https://outside.test/assets/app.js",
        "https://outside.test:8443/api/accounts",
        "https://example.test:9443/api/accounts",
        "https://example.test/api/accounts",
        "https://example.test:8443.outside.test/",
        "https://user:pw@example.test:8443/api/accounts",
        "https://example.test:8443@outside.test/",
        "http://127.0.0.1:8443/api/accounts",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
    ):
        outcome = _get(executor, url)
        assert outcome.status is ToolStatus.BLOCKED, (url, outcome.content)
        assert "XSS exact GET scope" not in outcome.content
    assert dispatched == list(allowed)


def test_origin_scope_mode_widens_the_xss_checks_to_one_origin_only(tmp_path, monkeypatch) -> None:
    spec = _spec(metadata=ORIGIN_MODE, urls=(ROOT,))
    _, _, wiring = _run_tooling(tmp_path, monkeypatch, spec)
    for name in ("xss_repeat_safe_target_check", "param_discover_url_check"):
        check = wiring[name]
        for url in (
            ROOT, *SAME_ORIGIN_ROUTES,
            "https://example.test:8443/api/accounts?id=2",
            "https://example.test:8443/api/search?keyword=x&page=2",
            "https://example.test:8443/assets/app%20v2.js",  # an ordinary escape is not ambiguous
            "https://example.test:8443/api/accounts;v=1/items",
            "https://example.test:8443/api/v1.2/..hidden/a.b",
            ROOT + "#/support/notices",  # hash route of the declared target, as in exact mode
        ):
            assert check(url), (name, url)
        for url in OUTSIDE_ORIGIN:
            assert not check(url), (name, url)

    # The same hostile URLs are refused in exact mode: the pair shows the origin-mode
    # assertions above are not satisfied by a check that simply accepts everything.
    exact_spec = _spec(metadata=ENABLED, urls=(ROOT,))
    exact = _run_xss_browser_configuration(exact_spec, BASE_POLICY, lambda _: _result())
    assert exact is not None
    exact_check = _xss_http_get_scope_check(exact_spec, exact[0])
    assert exact_check(ROOT + "#/support/notices")
    assert not any(exact_check(url) for url in (*SAME_ORIGIN_ROUTES, *OUTSIDE_ORIGIN))


def test_origin_scope_mode_browser_stays_on_the_single_origin(tmp_path, monkeypatch) -> None:
    seen: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result()

    spec = _spec(metadata={
        **ORIGIN_MODE,
        "xss_static_paths": json.dumps(["/assets/app.js"]),
        "xss_external_static_origins": json.dumps(["https://fonts.gstatic.com"]),
    }, urls=(ROOT,))
    configured = _run_xss_browser_configuration(spec, BASE_POLICY, observer)
    assert configured is not None
    policy, bounded = configured
    assert policy.allowed_hosts == ("example.test:8443",)
    assert policy.allowed_url_paths == BASE_POLICY.allowed_url_paths == ()
    # Display targets stay the operator-confirmed repeat-safe list.
    assert policy.repeat_safe_get_targets == (ROOT,)
    for url in (ROOT, *SAME_ORIGIN_ROUTES):
        assert policy.url_scope_error("url", url) is None
    for url in (
        "https://outside.test/assets/app.js", "https://example.test:9443/",
        "https://example.test/", "https://user:pw@example.test:8443/",
        "http://127.0.0.1:18443/status", "http://169.254.169.254/latest/meta-data/",
    ):
        assert policy.url_scope_error("url", url) is not None

    bounded(BrowserObservationRequest(
        display_url=ROOT + "#/support/notices", probe_id="__xss_probe_123456789012",
        observed_value="probe", policy=PolicyConfig(allowed_hosts=("outside.test",)),
    ))
    observed = seen[0]
    assert observed.policy == policy
    assert observed.exact_display_or_queryless_get is True
    assert observed.repeat_safe_read_paths == ()
    origin = ("https", "example.test", 8443)

    def reason(url: str, method: str = "GET", kind: str = "script") -> str | None:
        return _browser_block_reason(observed, url, method, origin, kind)

    assert reason("https://example.test:8443/assets/app.js") is None
    assert reason("https://example.test:8443/assets/index-D4f8a1c2.js") is None
    assert reason("https://example.test:8443/assets/index-9b1e.css", kind="stylesheet") is None
    assert reason("https://example.test:8443/api/accounts", kind="fetch") is None
    assert reason(ROOT + "assets/bundle%2fpart.js") is not None
    assert reason("https://example.test:8443/dashboard", kind="document") is None
    # Reads only, and no undeclared query even on the widened origin.
    assert reason("https://example.test:8443/api/accounts", "POST", "fetch") == "non_read_method"
    assert reason("https://example.test:8443/api/accounts", "DELETE", "fetch") == "non_read_method"
    assert reason(
        "https://example.test:8443/api/accounts?action=delete", kind="fetch"
    ) == "query_not_allowed"
    for url in (
        "https://outside.test/assets/app.js",
        "https://outside.test:8443/assets/app.js",
        "https://example.test:9443/assets/app.js",
        "https://example.test/assets/app.js",
        "http://example.test:8443/assets/app.js",
        "https://example.test:8443.outside.test/assets/app.js",
        "https://example.test:8443@outside.test/assets/app.js",
        "http://127.0.0.1:8443/assets/app.js",
        "http://169.254.169.254/latest/meta-data/",
    ):
        assert reason(url) == "other_origin", url
    assert reason("https://user:pw@example.test:8443/assets/app.js") is not None
    # Third-party static origins stay limited to stylesheet/font GETs.
    assert reason("https://fonts.gstatic.com/font.woff2", kind="font") is None
    assert reason("https://fonts.gstatic.com/script.js") == "other_origin"
    # A display query still needs a declared parameter name.
    with pytest.raises(ValueError, match="approved parameter"):
        bounded(BrowserObservationRequest(
            display_url=ROOT + "?action=delete", probe_id="__xss_probe_123456789012",
            observed_value="probe", policy=PolicyConfig(),
        ))

    # Integration: the run hands this same policy to the browser tools.
    _, _, wiring = _run_tooling(tmp_path, monkeypatch, spec)
    assert wiring["xss_browser_policy"] == policy
    assert wiring["xss_live_browser"] is True
    assert wiring["xss_admin_browser_observer"] is None
    assert wiring["xss_admin_http_policy"] is None


def test_origin_scope_mode_never_exceeds_a_path_scoped_policy(tmp_path, monkeypatch) -> None:
    narrow = PolicyConfig(
        allowed_hosts=("example.test:8443",),
        allowed_url_paths=("/", "/assets/**", "/api/**"),
    )
    spec = _spec(metadata=ORIGIN_MODE, urls=(ROOT,))
    executor, dispatched, wiring = _run_tooling(tmp_path, monkeypatch, spec, policy=narrow)
    policy = wiring["xss_browser_policy"]
    assert policy.allowed_hosts == ("example.test:8443",)
    assert policy.allowed_url_paths == narrow.allowed_url_paths
    check = wiring["xss_repeat_safe_target_check"]
    outside = "https://example.test:8443/admin/users"
    for url in SAME_ORIGIN_ROUTES:
        assert check(url) and _get(executor, url).status is ToolStatus.OK
    assert not check(outside)
    assert _get(executor, outside).status is ToolStatus.BLOCKED
    assert dispatched == list(SAME_ORIGIN_ROUTES)
    # Spellings a server may resolve to /admin must not ride on the /assets/** or /api/**
    # patterns: not in the XSS check, not on http_request, not in the browser policy.
    disguised = (
        "https://example.test:8443/assets/../admin/users",
        "https://example.test:8443/assets/%2e%2e/admin/users",
        "https://example.test:8443/assets/%2E%2e/admin/users",
        "https://example.test:8443/assets/..;/admin/users",
        "https://example.test:8443/assets/..%3Bparam/admin/users",
        "https://example.test:8443/assets/..%2fadmin/users",
        "https://example.test:8443/assets/..%5cadmin/users",
        "https://example.test:8443/api/%252e%252e/admin/users",
        "https://example.test:8443/api//admin/users",
    )
    for url in disguised:
        assert not check(url), url
        assert _get(executor, url).status is ToolStatus.BLOCKED, url
        assert policy.url_scope_error("url", url) is not None, url
    assert dispatched == list(SAME_ORIGIN_ROUTES)
    for url in (
        "https://example.test:8443/assets/app%20v2.js",
        "https://example.test:8443/api/v1.2/accounts",
    ):
        assert check(url) and policy.url_scope_error("url", url) is None, url

    seen: list[BrowserObservationRequest] = []
    _, bounded = _run_xss_browser_configuration(  # type: ignore[misc]
        spec, narrow, lambda request: (seen.append(request), _result())[1],
    )
    bounded(BrowserObservationRequest(
        display_url=ROOT, probe_id="__xss_probe_123456789012",
        observed_value="probe", policy=PolicyConfig(),
    ))
    origin = ("https", "example.test", 8443)
    assert _browser_block_reason(seen[0], SAME_ORIGIN_ROUTES[0], "GET", origin, "script") is None
    assert _browser_block_reason(
        seen[0], "https://example.test:8443/admin/app.js", "GET", origin, "script"
    ) == "path_not_allowed"
    for url in disguised:  # blocked; the reason code varies with how the URL parses
        assert _browser_block_reason(seen[0], url, "GET", origin, "script") is not None, url
    for display in (*disguised, outside):
        with pytest.raises(ValueError, match="outside the configured origin"):
            bounded(BrowserObservationRequest(
                display_url=display, probe_id="__xss_probe_123456789012",
                observed_value="probe", policy=PolicyConfig(),
            ))
    assert len(seen) == 1


def test_origin_scope_mode_keeps_every_other_browser_gate() -> None:
    def configure(metadata, urls=(ROOT,), policy=BASE_POLICY, observer=lambda _: _result()):
        return _run_xss_browser_configuration(_spec(metadata=metadata, urls=urls), policy, observer)

    with pytest.raises(PlannerError, match="repeat-safe"):
        configure({"xss_browser": "enabled", "xss_scope_mode": "origin"})
    with pytest.raises(PlannerError, match="observer"):
        configure(ORIGIN_MODE, observer=None)
    with pytest.raises(PlannerError, match="one exact origin"):
        configure(
            ORIGIN_MODE, urls=(ROOT, "https://other.test:8443/"),
            policy=PolicyConfig(allowed_hosts=("example.test:8443", "other.test:8443")),
        )
    with pytest.raises(PlannerError, match="outside configured scope"):
        configure(ORIGIN_MODE, policy=PolicyConfig(allowed_hosts=("other.test:8443",)))
    with pytest.raises(PlannerError, match="distinct HTTPS origins"):
        configure(
            {**ORIGIN_MODE, "xss_external_static_origins": json.dumps(["https://example.test"])},
            urls=("https://example.test/",),
            policy=PolicyConfig(allowed_hosts=("example.test",)),
        )
    # The versioned-font exception is bound to exact path entries the origin policy lacks.
    fonts = {"xss_versioned_font_paths": json.dumps(["/fonts/a.woff2?v=4.7.0"])}
    with pytest.raises(PlannerError, match="requires exact xss_scope_mode"):
        configure({**ORIGIN_MODE, **fonts})
    assert configure({**ENABLED, **fonts}) is not None
    # Without the browser opt-in the mode alone grants nothing.
    assert configure({"xss_scope_mode": "origin"}) is None


def test_origin_scope_mode_binds_the_display_url_to_scheme_host_and_port() -> None:
    """The policy matches host:port only and the observer derives the browser origin from
    the display URL, so the composition root must bind the scheme itself."""
    seen: list[BrowserObservationRequest] = []

    def observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        seen.append(request)
        return _result()

    spec = _spec(metadata=ORIGIN_MODE, urls=(ROOT,))
    policy, bounded = _run_xss_browser_configuration(spec, BASE_POLICY, observer)  # type: ignore[misc]

    def display(url: str) -> BrowserObservationResult:
        return bounded(BrowserObservationRequest(
            display_url=url, probe_id="__xss_probe_123456789012",
            observed_value="probe", policy=PolicyConfig(),
        ))

    downgraded = "http://example.test:8443/"
    # The gap this closes: the host:port policy alone accepts the other scheme.
    assert policy.url_scope_error("display_url", downgraded) is None
    for url in (
        downgraded,
        "http://example.test:8443/#/support/notices",
        "http://EXAMPLE.test:8443/",
        "https://example.test:9443/",
        "https://example.test/",
        "https://outside.test:8443/",
        "https://user:pw@example.test:8443/",
        "https://example.test:8443@outside.test/",
        "https://example.test:8443/%2e%2e/admin",
        "https://example.test:8443/dash\nboard",
        "https://example.test:8443//outside.test/",
        "ftp://example.test:8443/",
        "//example.test:8443/",
        "https://example.test:notaport/",
        "",
    ):
        with pytest.raises(ValueError, match="outside the configured origin"):
            display(url)
    assert seen == []
    for url in (ROOT, ROOT + "#/support/notices", "https://EXAMPLE.test:8443/dashboard"):
        assert display(url) == _result()
    assert [request.display_url for request in seen] == [
        ROOT, ROOT + "#/support/notices", "https://EXAMPLE.test:8443/dashboard",
    ]
    assert all(request.policy == policy for request in seen)


def test_origin_scope_mode_does_not_carry_the_customer_url_exception() -> None:
    admin = "https://bank.example:8443/console/inquiries"
    customer = "https://bank.example/support"
    policy = PolicyConfig(allowed_hosts=("bank.example:443", "bank.example:8443"))
    declared = {"xss_customer_get_targets": json.dumps([customer])}

    # Exact mode keeps the reviewed exception (the allow case paired with the refusals below).
    exact_spec = _spec(metadata={**ENABLED, **declared}, urls=(admin,))
    exact = _run_xss_browser_configuration(exact_spec, policy, lambda _: _result())
    assert exact is not None
    assert _xss_http_get_scope_check(exact_spec, exact[0], additional_http_policy=policy)(customer)

    origin_spec = _spec(metadata={**ORIGIN_MODE, **declared}, urls=(admin,))
    with pytest.raises(PlannerError, match="xss_customer_get_targets requires exact"):
        _run_xss_browser_configuration(origin_spec, policy, lambda _: _result())
    # Even with a browser policy built some other way, the check grants nothing at all.
    plain = _run_xss_browser_configuration(
        _spec(metadata=ORIGIN_MODE, urls=(admin,)), policy, lambda _: _result()
    )
    assert plain is not None
    for extra in (policy, None):
        check = _xss_http_get_scope_check(origin_spec, plain[0], additional_http_policy=extra)
        assert not check(customer)
        assert not check(admin)
        assert not check("https://bank.example:8443/api/accounts")
    # Without the declaration, origin mode covers the admin origin and not the customer one.
    check = _xss_http_get_scope_check(
        _spec(metadata=ORIGIN_MODE, urls=(admin,)), plain[0], additional_http_policy=policy,
    )
    assert check(admin) and check("https://bank.example:8443/api/accounts")
    assert not check(customer) and not check("https://bank.example/other")


def test_origin_mode_explicit_zero_port_is_not_the_default_port() -> None:
    target = "https://example.test/"
    spec = _spec(metadata=ORIGIN_MODE, urls=(target,))
    policy = PolicyConfig(allowed_hosts=("example.test",))
    seen = []
    browser, observe = _run_xss_browser_configuration(
        spec, policy, lambda request: (seen.append(request.display_url), _result())[1],
    )
    check = _xss_http_get_scope_check(spec, browser)
    request = BrowserObservationRequest(display_url=target, probe_id="probe", observed_value="",
                                        policy=policy)
    valid = (target, "https://example.test:443/")
    for url in valid:
        assert check(url)
        observe(dataclasses.replace(request, display_url=url))
    invalid = "https://example.test:0/"
    assert not check(invalid)
    with pytest.raises(ValueError, match="outside the configured origin"):
        observe(dataclasses.replace(request, display_url=invalid))
    with pytest.raises(PlannerError):
        _run_xss_browser_configuration(
            _spec(metadata=ORIGIN_MODE, urls=(invalid,)), policy, lambda _: _result(),
        )
    assert seen == list(valid)


def test_origin_mode_rejects_ambiguous_declared_target() -> None:
    url = ROOT + "assets/bundle%2fpart.js"
    spec = _spec(metadata=ORIGIN_MODE, urls=(url,))
    check = _xss_http_get_scope_check(spec, BASE_POLICY)
    assert not check(url) and not check(url + "#route")
    with pytest.raises(PlannerError):
        _run_xss_browser_configuration(spec, BASE_POLICY, lambda _: _result())


@pytest.mark.parametrize("path, ambiguous", [
    ("/", False), ("/assets/app.js", False), ("/api/v1.2/accounts", False),
    ("/assets/app%20v2.js", False), ("/api/%EA%B0%80", False), ("/a/..hidden/b...", False),
    ("/api/accounts;v=1", False), ("/dir/", False),
    ("/a/../b", True), ("/a/./b", True), ("/..", True), ("/a/..;x=1/b", True),
    ("/a/..%3bx=1/b", True), ("/a/%3B/b", False),
    ("/a/%2e%2e/b", True), ("/a/%2E/b", True), ("/a/.%2e/b", True),
    ("/a%2fb", True), ("/a%2Fb", True), ("/a%5cb", True), ("/a\\b", True),
    ("/a//b", True), ("//host/b", True), ("/a/%252e%252e/b", True),
    ("/a%00", True), ("/a%0d%0a", True), ("/a%7f", True), ("/a%", True), ("/a%zz", True),
])
def test_ambiguous_paths_never_match_a_path_allowlist(path: str, ambiguous: bool) -> None:
    from base_harness.config import url_path_is_ambiguous

    assert url_path_is_ambiguous(path) is ambiguous
    scoped = PolicyConfig(allowed_hosts=("example.test:8443",), allowed_url_paths=("/**",))
    url = "https://example.test:8443" + path
    assert (scoped.url_scope_error("url", url) is not None) is ambiguous
    # A policy without a path allowlist is host-wide as before.
    assert BASE_POLICY.url_scope_error("url", url) is None
