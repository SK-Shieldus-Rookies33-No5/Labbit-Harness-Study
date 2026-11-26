"""Opt-in, same-origin navigation observation after a verified XSS execution.

This is a separate capability result, not a second XSS verdict. The operator
configures one exact goal path; the model may only refer to a same-run FAIL.
The injected JavaScript makes one fixed navigation attempt and never reads
cookies, page content, or a flag.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from base_harness.auth_contract import CapturedCookie
from base_harness.config import PolicyConfig
from base_harness.protocols import PolicyGuard
from base_harness.redaction import mask_url
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import TransactionStore
from base_harness.types import PolicyDecision, ToolContext, ToolOutput, ToolSpec

from .browser_runtime import (
    STATIC_ASSET_SUFFIXES,
    _captured_browser_cookie_items,
    _diagnostic_path,
    _external_request_headers,
    normalize_external_static_origin,
)
from .capability import _context, _portfolio_template, _validated_original, _wrap, _wrap_portfolio
from .probe_plan import _replace_fragment_marker, _replace_marker, _target
from .verdict import XssObservationStore

_GOAL_PATH = re.compile(r"/[A-Za-z0-9/_-]+(?:\.[A-Za-z0-9_-]+)?\Z")
_ASSET_PATH = re.compile(r"/[A-Za-z0-9._~/-]+\Z")
_FONT_VERSION = re.compile(r"v=[0-9]+(?:\.[0-9]+){0,3}\Z")
ProxyContextFactory = Callable[
    [tuple[str, ...], PolicyGuard, NetworkRequestBudget, int],
    AbstractContextManager[str],
]


def valid_goal_path(path: str) -> bool:
    return (
        isinstance(path, str)
        and len(path) <= 160
        and _GOAL_PATH.fullmatch(path) is not None
        and not path.startswith("//")
        and all(segment not in {"", ".", ".."} for segment in path[1:].split("/"))
    )


def _valid_static_asset_path(path: str) -> bool:
    return (
        isinstance(path, str)
        and len(path) <= 240
        and _ASSET_PATH.fullmatch(path) is not None
        and not path.startswith("//")
        and all(segment not in {"", ".", ".."} for segment in path[1:].split("/"))
    )


def goal_navigation_script(path: str) -> str:
    """One fixed JS variant; numeric encoding keeps the path out of JS quotes."""
    if not valid_goal_path(path):
        raise ValueError("goal must be an exact queryless absolute path")
    return "location.assign(String.fromCharCode(" + ",".join(str(ord(char)) for char in path) + "))"


def _wire_url(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _network_key(url: str) -> tuple[str, str, int, str, str] | None:
    """Compare exact wire path/query with a normalized default port."""
    origin = _origin(url)
    if origin is None:
        return None
    parts = urlsplit(url)
    if parts.fragment:
        return None
    return (*origin, parts.path or "/", parts.query)


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
        ):
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return parts.scheme, parts.hostname.lower(), port


@dataclass(frozen=True, slots=True)
class GoalNavigationRequest:
    baseline_url: str = field(repr=False)
    probe_url: str = field(repr=False)
    goal_url: str = field(repr=False)
    policy: PolicyConfig = field(repr=False)
    input_location: str = "query"
    auth_headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    browser_cookies: tuple[CapturedCookie, ...] = field(default=(), repr=False, compare=False)
    static_asset_paths: tuple[str, ...] = ()
    versioned_font_paths: tuple[str, ...] = ()
    external_static_origins: tuple[str, ...] = ()
    timeout_s: float = 25.0
    observation_window_ms: int = 1500
    max_requests: int = 128
    network_budget: NetworkRequestBudget | None = field(default=None, repr=False, compare=False)
    proxy_context_factory: ProxyContextFactory | None = field(
        default=None, repr=False, compare=False
    )


@dataclass(frozen=True, slots=True)
class GoalNavigationResult:
    status: str
    observation_complete: bool
    baseline_stayed_source: bool
    probe_reached_goal: bool
    goal_response_status: int | None
    requests_seen: int
    blocked_requests: int
    source_probe_html_observed: bool | None = None
    source_script_preserved: bool | None = None
    request_limit_reached: bool = False
    blocked_nonstatic_request: bool = False
    blocked_request_details: tuple[tuple[str, str, str], ...] = ()
    blocked_before_goal: int = 0
    blocked_after_goal: int = 0
    blocked_post_goal_xhr: int = 0
    blocked_disqualifying_request: bool = False


class GoalNavigationRuntimeError(RuntimeError):
    """Only a fixed phase and exception class cross the observer boundary."""

    def __init__(self, phase: str, error_type: str) -> None:
        self.phase = phase
        self.error_type = error_type
        super().__init__("goal navigation browser observation incomplete")


def _validate_request(request: GoalNavigationRequest) -> None:
    source = urlsplit(request.baseline_url)
    probe = urlsplit(request.probe_url)
    goal = urlsplit(request.goal_url)
    if (
        request.input_location not in {"query", "fragment_query"}
        or _origin(request.baseline_url) is None
        or _origin(request.baseline_url) != _origin(request.probe_url)
        or _origin(request.baseline_url) != _origin(request.goal_url)
        or source.path != probe.path
        or source.path == goal.path
        or (request.input_location == "query" and (source.fragment or probe.fragment))
        or (
            request.input_location == "fragment_query"
            and (not source.fragment or not probe.fragment or source.query != probe.query)
        )
        or not valid_goal_path(goal.path)
        or goal.query
        or goal.fragment
        or request.baseline_url == request.probe_url
        or any(
            mask_url(url) != url
            for url in (request.baseline_url, request.probe_url, request.goal_url)
        )
        or any(
            request.policy.url_scope_error("url", url) is not None
            for url in (request.baseline_url, request.probe_url, request.goal_url)
        )
        or _target(request.baseline_url)
        not in frozenset(_target(value) for value in request.policy.repeat_safe_get_targets)
    ):
        raise ValueError("baseline, probe, and goal must be exact scoped GET URLs")
    if not (5 <= request.timeout_s <= 45) or not (1000 <= request.observation_window_ms <= 3000):
        raise ValueError("invalid observation timeout")
    if type(request.max_requests) is not int or not (2 <= request.max_requests <= 128):
        raise ValueError("invalid request limit")
    if len(request.static_asset_paths) > 64 or len(request.versioned_font_paths) > 8:
        raise ValueError("too many browser asset paths")
    if len(request.external_static_origins) > 4 or any(
        normalize_external_static_origin(value) != value
        or _origin(value) == _origin(request.probe_url)
        for value in request.external_static_origins
    ):
        raise ValueError("invalid external static origin")
    if request.external_static_origins and any(
        name.lower() != "cookie" for name in request.auth_headers
    ):
        raise ValueError("external static origins require cookie-only session headers")
    for path in request.static_asset_paths:
        if (
            not isinstance(path, str)
            or not _valid_static_asset_path(path)
            or Path(path).suffix.lower() not in STATIC_ASSET_SUFFIXES
            or request.policy.url_scope_error(
                "asset", urlunsplit((source.scheme, source.netloc, path, "", ""))
            )
            is not None
        ):
            raise ValueError("browser static asset is outside policy")
    for value in request.versioned_font_paths:
        parts = urlsplit(value)
        if (
            parts.scheme
            or parts.netloc
            or parts.fragment
            or parts.path not in request.static_asset_paths
            or Path(parts.path).suffix.lower() not in {".woff", ".woff2", ".ttf"}
            or _FONT_VERSION.fullmatch(parts.query) is None
            or value != f"{parts.path}?{parts.query}"
        ):
            raise ValueError("invalid exact versioned font path")


class _ExactGoalGuard:
    """Enforce each proxy hop, including browser-followed server redirects."""

    def __init__(self, request: GoalNavigationRequest) -> None:
        source = urlsplit(request.baseline_url)
        origin = (source.scheme, source.netloc)
        urls = {
            _wire_url(request.baseline_url),
            _wire_url(request.probe_url),
            request.goal_url,
        }
        urls.update(urlunsplit((*origin, path, "", "")) for path in request.static_asset_paths)
        for value in request.versioned_font_paths:
            parts = urlsplit(value)
            urls.add(urlunsplit((*origin, parts.path, parts.query, "")))
        self._allowed = frozenset(key for url in urls if (key := _network_key(url)) is not None)
        self._external = frozenset(_origin(value) for value in request.external_static_origins)

    def check(self, _spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision:
        url, method = arguments.get("url"), arguments.get("method")
        if method == "GET" and isinstance(url, str) and _network_key(url) in self._allowed:
            return PolicyDecision.allow()
        if method == "GET" and isinstance(url, str) and self._external_asset_allowed(url):
            return PolicyDecision.allow()
        return PolicyDecision.deny(
            "xss_goal_exact_get", "request outside exact goal-navigation scope"
        )

    def _external_asset_allowed(self, url: str) -> bool:
        origin = _origin(url)
        if origin not in self._external:
            return False
        parts = urlsplit(url)
        if parts.fragment or parts.username is not None or parts.password is not None:
            return False
        if origin == ("https", "fonts.googleapis.com", 443):
            return (
                parts.path in {"/css", "/css2"}
                and 1 <= len(parts.query) <= 512
                and re.fullmatch(r"[A-Za-z0-9_%+&=.,:;@-]+", parts.query) is not None
            )
        return (
            not parts.query
            and _valid_static_asset_path(parts.path)
            and Path(parts.path).suffix.lower() in {".css", ".woff", ".woff2", ".ttf"}
        )


def _add_session_cookies(context: Any, request: GoalNavigationRequest) -> None:
    cookie_values = [
        value for name, value in request.auth_headers.items() if name.lower() == "cookie"
    ]
    if cookie_values and request.browser_cookies:
        raise ValueError("browser cookies conflict with a raw Cookie header")
    if request.browser_cookies:
        context.add_cookies(
            _captured_browser_cookie_items(request.browser_cookies, request.probe_url)
        )
        return
    cookies = SimpleCookie()
    for value in cookie_values:
        cookies.load(value)
    if not cookies:
        return
    source = urlsplit(request.probe_url)
    context.add_cookies(
        [
            {
                "name": morsel.key,
                "value": morsel.value,
                "url": f"{source.scheme}://{source.netloc}/",
                "httpOnly": True,
                "secure": source.scheme == "https",
            }
            for morsel in cookies.values()
        ]
    )


def observe_goal_navigation(request: GoalNavigationRequest) -> GoalNavigationResult:
    """Compare baseline and probe browsers; never expose raw browser errors."""
    _validate_request(request)
    stage = ["proxy_setup"]
    try:
        return _observe_goal_navigation(request, stage)
    except Exception as exc:
        raise GoalNavigationRuntimeError(stage[0], type(exc).__name__) from None


def _observe_goal_navigation(
    request: GoalNavigationRequest, stage: list[str]
) -> GoalNavigationResult:
    if request.proxy_context_factory is None:
        raise RuntimeError("operator proxy context is required")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError("Playwright is required for goal navigation observation") from exc

    budget = request.network_budget or NetworkRequestBudget(request.max_requests)
    denied_before = budget.denied
    guard = _ExactGoalGuard(request)
    seen = 0
    blocked = 0
    blocked_nonstatic = False
    blocked_disqualifying = False
    blocked_before_goal = 0
    blocked_after_goal = 0
    blocked_post_goal_xhr = 0
    blocked_details: list[tuple[str, str, str]] = []
    goal_document_ok = False
    goal_frame_reached = False
    post_goal_confirmed = False
    baseline_stayed = False
    reached = False
    probe_goto_interrupted = False
    source_probe_html_observed = False
    source_script_preserved: bool | None = None
    goal_status: int | None = None
    source_origin = _origin(request.baseline_url)
    assert source_origin is not None
    host, port = source_origin[1], source_origin[2]
    host_entry = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    external_hosts = tuple(
        f"{urlsplit(value).hostname}:443" for value in request.external_static_origins
    )
    extra_headers = {
        name: value for name, value in request.auth_headers.items() if name.lower() != "cookie"
    }
    with (
        request.proxy_context_factory(
            (host_entry, *external_hosts), guard, budget, request.max_requests
        ) as proxy_url,
        sync_playwright() as playwright,
    ):
        proxy_parts = urlsplit(proxy_url)
        if (
            proxy_parts.scheme != "http"
            or proxy_parts.hostname not in {"127.0.0.1", "::1"}
            or proxy_parts.port is None
            or proxy_parts.username is not None
            or proxy_parts.password is not None
            or proxy_parts.path not in {"", "/"}
            or proxy_parts.query
            or proxy_parts.fragment
        ):
            raise RuntimeError("operator proxy context must be loopback HTTP")
        stage[0] = "browser_launch"
        try:
            browser = playwright.chromium.launch(
                headless=True,
                channel="chrome",
                proxy={"server": proxy_url},
                args=["--ignore-certificate-errors", "--proxy-bypass-list=<-loopback>"],
            )
        except Exception as chrome_error:
            if not Path(playwright.chromium.executable_path).exists():
                raise RuntimeError("Chrome or Playwright Chromium unavailable") from chrome_error
            browser = playwright.chromium.launch(
                headless=True,
                proxy={"server": proxy_url},
                args=["--ignore-certificate-errors", "--proxy-bypass-list=<-loopback>"],
            )
        try:
            stage[0] = "browser_context"
            context = browser.new_context(
                ignore_https_errors=True, service_workers="block", extra_http_headers=extra_headers
            )
            _add_session_cookies(context, request)
            if not hasattr(context, "route_web_socket"):
                raise RuntimeError("Playwright WebSocket routing is required")

            def record_block(reason: str, url: str, resource_type: str) -> None:
                nonlocal blocked, blocked_nonstatic, blocked_disqualifying
                nonlocal blocked_before_goal, blocked_after_goal, blocked_post_goal_xhr
                blocked += 1
                if post_goal_confirmed:
                    blocked_after_goal += 1
                else:
                    blocked_before_goal += 1
                if resource_type not in {"image", "font", "stylesheet"}:
                    blocked_nonstatic = True
                    if post_goal_confirmed and resource_type == "xhr":
                        blocked_post_goal_xhr += 1
                    else:
                        blocked_disqualifying = True
                if len(blocked_details) < 8:
                    path = _diagnostic_path(url, source_origin)
                    if path == "[other-origin]":
                        path = "[external-origin]"
                    item = (reason, resource_type[:24], path)
                    if item not in blocked_details:
                        blocked_details.append(item)

            def block_socket(socket: Any) -> None:
                nonlocal seen
                seen += 1
                record_block("websocket_blocked", getattr(socket, "url", ""), "websocket")
                socket.close()

            context.route_web_socket("**/*", block_socket)

            def route_exact(route: Any) -> None:
                nonlocal seen
                seen += 1
                try:
                    url = _wire_url(route.request.url)
                except ValueError:
                    record_block("invalid_url", route.request.url, route.request.resource_type)
                    route.abort()
                    return
                reason = ""
                if seen > request.max_requests:
                    reason = "request_limit"
                elif route.request.method != "GET":
                    reason = "non_get_method"
                elif not guard.check(None, {"url": url, "method": "GET"}).allowed:
                    reason = (
                        "other_origin"
                        if _origin(url) != source_origin
                        else "path_or_query_not_allowed"
                    )
                elif _origin(url) != source_origin and route.request.resource_type not in {
                    "stylesheet",
                    "font",
                }:
                    reason = "external_resource_type"
                if reason:
                    record_block(reason, url, route.request.resource_type)
                    route.abort()
                else:
                    if _origin(url) == source_origin:
                        route.continue_()
                    else:
                        route.continue_(headers=_external_request_headers(route.request.headers))

            context.route("**/*", route_exact)
            try:
                stage[0] = "baseline_navigation"
                baseline = context.new_page()
                try:
                    response = baseline.goto(
                        request.baseline_url,
                        wait_until="domcontentloaded",
                        timeout=max(1000, int(request.timeout_s * 1000 / 3)),
                    )
                    stage[0] = "baseline_observation"
                    baseline.wait_for_timeout(request.observation_window_ms)
                    baseline_stayed = (
                        response is not None
                        and 200 <= response.status < 300
                        and (response.header_value("content-type") or "")
                        .lower()
                        .startswith("text/html")
                        and baseline.url == request.baseline_url
                    )
                finally:
                    baseline.close()

                if baseline_stayed and budget.denied == denied_before:
                    stage[0] = "probe_navigation"
                    page = context.new_page()
                    try:
                        goal_responses: list[tuple[int, str]] = []
                        source_responses: list[Any] = []

                        def capture(response: Any) -> None:
                            nonlocal goal_document_ok, post_goal_confirmed
                            if (
                                _network_key(response.url)
                                == _network_key(_wire_url(request.probe_url))
                                and response.request.resource_type == "document"
                                and response.request.redirected_from is None
                            ):
                                source_responses.append(response)
                            if (
                                response.url == request.goal_url
                                and response.request.resource_type == "document"
                                and response.request.redirected_from is None
                            ):
                                media = response.header_value("content-type") or ""
                                goal_responses.append((response.status, media))
                                if 200 <= response.status < 300 and media.lower().startswith(
                                    "text/html"
                                ):
                                    goal_document_ok = True
                                    post_goal_confirmed = goal_frame_reached

                        def capture_frame(frame: Any) -> None:
                            nonlocal goal_frame_reached, post_goal_confirmed
                            if frame == page.main_frame and frame.url == request.goal_url:
                                goal_frame_reached = True
                                post_goal_confirmed = goal_document_ok

                        page.on("response", capture)
                        page.on("framenavigated", capture_frame)
                        try:
                            page.goto(
                                request.probe_url,
                                wait_until="domcontentloaded",
                                timeout=max(1000, int(request.timeout_s * 1000 / 3)),
                            )
                        except Exception:
                            # A script-initiated navigation can interrupt the
                            # initial goto. Accept only if the final document
                            # independently proves the exact goal.
                            probe_goto_interrupted = True
                        stage[0] = "probe_observation"
                        page.wait_for_timeout(request.observation_window_ms)
                        if source_responses:
                            source_response = source_responses[-1]
                            source_probe_html_observed = 200 <= source_response.status < 300 and (
                                source_response.header_value("content-type") or ""
                            ).lower().startswith("text/html")
                            if source_probe_html_observed:
                                try:
                                    source_script_preserved = (
                                        source_response.text().count(
                                            goal_navigation_script(urlsplit(request.goal_url).path)
                                        )
                                        == 1
                                    )
                                except Exception:
                                    source_script_preserved = None
                        if goal_responses:
                            goal_status = goal_responses[-1][0]
                        reached = page.url == request.goal_url and any(
                            200 <= status < 300 and media.lower().startswith("text/html")
                            for status, media in goal_responses
                        )
                    finally:
                        page.close()
            finally:
                context.close()
        finally:
            browser.close()
    positive = (
        baseline_stayed
        and source_probe_html_observed
        and reached
        and not blocked_disqualifying
        and seen <= request.max_requests
        and budget.denied == denied_before
    )
    negative_complete = (
        baseline_stayed
        and source_probe_html_observed
        and not reached
        and blocked == 0
        and budget.denied == denied_before
        and not probe_goto_interrupted
    )
    complete = positive or negative_complete
    status = "OBSERVED" if positive else "NOT_OBSERVED" if negative_complete else "INCONCLUSIVE"
    return GoalNavigationResult(
        status=status,
        observation_complete=complete,
        baseline_stayed_source=baseline_stayed,
        probe_reached_goal=reached,
        goal_response_status=goal_status,
        requests_seen=min(seen, request.max_requests + 1),
        blocked_requests=min(blocked, request.max_requests + 1),
        source_probe_html_observed=source_probe_html_observed,
        source_script_preserved=source_script_preserved,
        request_limit_reached=seen > request.max_requests,
        blocked_nonstatic_request=blocked_nonstatic,
        blocked_request_details=tuple(blocked_details),
        blocked_before_goal=blocked_before_goal,
        blocked_after_goal=blocked_after_goal,
        blocked_post_goal_xhr=blocked_post_goal_xhr,
        blocked_disqualifying_request=blocked_disqualifying,
    )


def _review(
    reason_code: str,
    *,
    result: GoalNavigationResult | None = None,
    evidence_call_ids: tuple[str, ...] = (),
    browser_error_phase: str = "",
    browser_error_type: str = "",
) -> ToolOutput:
    observed: dict[str, Any] = {}
    if result is not None:
        observed = {
            "baseline_stayed_source": result.baseline_stayed_source,
            "probe_reached_goal": result.probe_reached_goal,
            "source_probe_html_observed": result.source_probe_html_observed,
            "source_script_preserved": result.source_script_preserved,
            "goal_response_status": result.goal_response_status,
            "requests_seen": result.requests_seen,
            "blocked_requests": result.blocked_requests,
            "request_limit_reached": result.request_limit_reached,
            "blocked_nonstatic_request": result.blocked_nonstatic_request,
            "blocked_before_goal": result.blocked_before_goal,
            "blocked_after_goal": result.blocked_after_goal,
            "blocked_post_goal_xhr": result.blocked_post_goal_xhr,
            "blocked_disqualifying_request": result.blocked_disqualifying_request,
            "blocked_request_details": [
                {"reason": reason, "resource_type": resource_type, "path": path}
                for reason, resource_type, path in result.blocked_request_details
            ],
        }
    return ToolOutput(
        json.dumps(
            {
                "assessment": "goal_navigation",
                "status": "REVIEW",
                "reason_code": reason_code,
                "evidence_call_ids": list(evidence_call_ids),
                "limitations": ["No flag or goal page content was returned or exported."],
                **(
                    {
                        "browser_error_phase": browser_error_phase,
                        "browser_error_type": browser_error_type,
                    }
                    if browser_error_phase
                    else {}
                ),
                **observed,
            }
        )
    )


def xss_goal_navigation_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    *,
    policy: PolicyConfig,
    goal_url: str,
    auth_store: AuthContextStore | None = None,
    static_asset_paths: tuple[str, ...] = (),
    versioned_font_paths: tuple[str, ...] = (),
    external_static_origins: tuple[str, ...] = (),
    network_budget: NetworkRequestBudget | None = None,
    proxy_context_factory: ProxyContextFactory | None = None,
    observer: Callable[[GoalNavigationRequest], GoalNavigationResult] = observe_goal_navigation,
) -> ToolSpec:
    """Create a capability ToolSpec for one approved exact goal URL."""
    goal = urlsplit(goal_url)
    goal_path = goal.path
    if (
        _origin(goal_url) is None
        or not valid_goal_path(goal_path)
        or goal.query
        or goal.fragment
        or _wire_url(goal_url) != goal_url
        or mask_url(goal_url) != goal_url
        or policy.url_scope_error("goal_url", goal_url) is not None
    ):
        raise ValueError("goal_url must be an exact scoped queryless URL")

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if arguments.get("method") != "GET" or arguments.get("goal_url") != goal_url:
            return _review("XSS_GOAL_ARGUMENT_MISMATCH")
        if arguments.get("mode") not in {"reflected", "dom"}:
            return _review("XSS_GOAL_CONTEXT_UNSUPPORTED")
        safe_targets = frozenset(
            target
            for value in policy.repeat_safe_get_targets
            if (target := _target(value)) is not None
        )
        denied_before = network_budget.denied if network_budget is not None else 0
        try:
            proof_arguments = {
                **arguments,
                "observation_call_id": arguments["browser_call_id"],
            }
            kind, mode, location, original_url, baseline_id, original_value, prefix = (
                _validated_original(store, observations, context, proof_arguments, safe_targets)
            )
            baseline = store.get(context.run_id, baseline_id)
            probe = store.get(context.run_id, arguments["probe_call_id"])
            if baseline is None or probe is None:
                return _review("XSS_GOAL_PROOF_INCOMPLETE")
            baseline_url = baseline["request"]["url"]
            baseline_auth = baseline["request"].get("auth_context_id", "")
            probe_auth = probe["request"].get("auth_context_id", "")
            if (
                not isinstance(baseline_url, str)
                or not isinstance(probe_auth, str)
                or baseline_auth != probe_auth
            ):
                return _review("XSS_GOAL_AUTH_CONTEXT_MISMATCH")
            original = urlsplit(original_url)
            if _origin(original_url) != _origin(goal_url) or original.path == goal_path:
                return _review("XSS_GOAL_TARGET_OUT_OF_SCOPE")
            script = goal_navigation_script(goal_path)
            if kind == "script_text":
                payload = (
                    prefix
                    + "';}"
                    + script
                    + ";function __harness_resume_"
                    + arguments["probe_id"]
                    + "(){var _='"
                )
            elif kind == "script_numeric":
                payload = prefix + ";}" + script + ";{"
            else:
                _, delivery, quote = _context(
                    arguments["template_id"], mode, location, original_value
                )
                payload = (
                    _wrap_portfolio(arguments["template_id"], kind, quote, script)
                    if _portfolio_template(arguments["template_id"], kind)
                    else _wrap(delivery, quote, script)
                )
            replace = _replace_fragment_marker if location == "fragment_query" else _replace_marker
            goal_probe_url = replace(original_url, arguments["parameter"], original_value, payload)
            if (
                goal_probe_url is None
                or len(goal_probe_url) > 4096
                or mask_url(goal_probe_url) != goal_probe_url
                or _target(goal_probe_url) != _target(original_url)
                or policy.url_scope_error("goal_probe", goal_probe_url) is not None
            ):
                return _review("XSS_GOAL_PROBE_OUT_OF_SCOPE")
            auth_headers: dict[str, str] = {}
            browser_cookies = ()
            if probe_auth:
                if auth_store is None:
                    return _review("XSS_GOAL_AUTH_CONTEXT_MISSING")
                auth_headers = auth_store.inject(probe_auth, goal_probe_url, {})
                browser_cookies = auth_store.browser_cookies(probe_auth, goal_probe_url)
            request = GoalNavigationRequest(
                baseline_url=baseline_url,
                probe_url=goal_probe_url,
                goal_url=goal_url,
                policy=policy,
                input_location=location,
                auth_headers={
                    name: value for name, value in auth_headers.items()
                    if not browser_cookies or name.lower() != "cookie"
                },
                browser_cookies=browser_cookies,
                static_asset_paths=static_asset_paths,
                versioned_font_paths=versioned_font_paths,
                external_static_origins=external_static_origins,
                network_budget=network_budget,
                proxy_context_factory=proxy_context_factory,
                timeout_s=min(45.0, max(5.0, context.timeout_s - 2.0)),
            )
            _validate_request(request)
            result = observer(request)
        except (ValueError, TypeError, KeyError, AttributeError, AuthContextError):
            return _review("XSS_GOAL_PROOF_INCOMPLETE")
        except GoalNavigationRuntimeError as exc:
            return _review(
                "XSS_GOAL_BROWSER_INCOMPLETE",
                browser_error_phase=exc.phase,
                browser_error_type=exc.error_type,
            )
        except Exception:
            return _review(
                "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED"
                if network_budget is not None and network_budget.denied > denied_before
                else "XSS_GOAL_BROWSER_INCOMPLETE"
            )
        if network_budget is not None and network_budget.denied > denied_before:
            return _review("XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED")
        if (
            result.status not in {"OBSERVED", "NOT_OBSERVED", "INCONCLUSIVE"}
            or type(result.observation_complete) is not bool
            or type(result.baseline_stayed_source) is not bool
            or type(result.probe_reached_goal) is not bool
            or type(result.requests_seen) is not int
            or not 2 <= result.requests_seen <= 129
            or type(result.blocked_requests) is not int
            or not 0 <= result.blocked_requests <= result.requests_seen
            or type(result.request_limit_reached) is not bool
            or type(result.blocked_nonstatic_request) is not bool
            or type(result.blocked_disqualifying_request) is not bool
            or any(
                type(value) is not int or not 0 <= value <= result.blocked_requests
                for value in (
                    result.blocked_before_goal,
                    result.blocked_after_goal,
                    result.blocked_post_goal_xhr,
                )
            )
            or result.blocked_before_goal + result.blocked_after_goal != result.blocked_requests
            or result.blocked_post_goal_xhr > result.blocked_after_goal
            or (
                result.blocked_disqualifying_request
                and not result.blocked_nonstatic_request
            )
            or (
                result.blocked_nonstatic_request
                and not result.blocked_disqualifying_request
                and result.blocked_post_goal_xhr == 0
            )
            or not isinstance(result.blocked_request_details, tuple)
            or len(result.blocked_request_details) > 8
            or any(
                not isinstance(item, tuple)
                or len(item) != 3
                or not all(isinstance(part, str) for part in item)
                or len(item[0]) > 32
                or len(item[1]) > 24
                or len(item[2]) > 160
                or "?" in item[2]
                or "#" in item[2]
                or "://" in item[2]
                for item in result.blocked_request_details
            )
            or result.source_probe_html_observed not in {None, True, False}
            or result.source_script_preserved not in {None, True, False}
            or (
                result.goal_response_status is not None
                and (
                    type(result.goal_response_status) is not int
                    or not 100 <= result.goal_response_status <= 599
                )
            )
            or (
                result.status == "OBSERVED"
                and not (
                    result.observation_complete
                    and result.baseline_stayed_source
                    and result.probe_reached_goal
                    and not result.blocked_disqualifying_request
                    and not result.request_limit_reached
                    and result.goal_response_status is not None
                    and 200 <= result.goal_response_status < 300
                )
            )
            or (
                result.status == "NOT_OBSERVED"
                and not (
                    result.observation_complete
                    and result.baseline_stayed_source
                    and not result.probe_reached_goal
                    and result.blocked_requests == 0
                )
            )
        ):
            return _review("XSS_GOAL_BROWSER_INCOMPLETE")
        if result.status == "INCONCLUSIVE":
            return _review(
                "XSS_GOAL_BROWSER_INCOMPLETE",
                result=result,
                evidence_call_ids=(
                    arguments["baseline_call_id"],
                    arguments["probe_call_id"],
                    arguments["browser_call_id"],
                    context.call_id,
                ),
            )
        return ToolOutput(
            json.dumps(
                {
                    "assessment": "goal_navigation",
                    "status": result.status,
                    "reason_code": "XSS_GOAL_" + result.status,
                    "goal_path": goal_path,
                    "observation_complete": result.observation_complete,
                    "baseline_stayed_source": result.baseline_stayed_source,
                    "probe_reached_goal": result.probe_reached_goal,
                    "goal_response_status": result.goal_response_status,
                    "requests_seen": result.requests_seen,
                    "blocked_requests": result.blocked_requests,
                    "request_limit_reached": result.request_limit_reached,
                    "blocked_nonstatic_request": result.blocked_nonstatic_request,
                    "blocked_before_goal": result.blocked_before_goal,
                    "blocked_after_goal": result.blocked_after_goal,
                    "blocked_post_goal_xhr": result.blocked_post_goal_xhr,
                    "blocked_disqualifying_request": result.blocked_disqualifying_request,
                    "blocked_request_details": [
                        {"reason": reason, "resource_type": resource_type, "path": path}
                        for reason, resource_type, path in result.blocked_request_details
                    ],
                    "source_probe_html_observed": result.source_probe_html_observed,
                    "source_script_preserved": result.source_script_preserved,
                    "goal_observation_call_id": context.call_id,
                    "evidence_call_ids": [
                        arguments["baseline_call_id"],
                        arguments["probe_call_id"],
                        arguments["browser_call_id"],
                        context.call_id,
                    ],
                    "limitations": [
                        "This demonstrates an exact same-origin navigation only. "
                        "No flag or goal page content was returned or exported."
                    ],
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_goal_navigation",
        description=(
            "After a same-run XSS FAIL, compare baseline and one fixed "
            "same-origin goal navigation in a bounded browser."
        ),
        parameters={
            "type": "object",
            "properties": {
                "method": {"type": "string", "const": "GET"},
                "goal_url": {"type": "string", "const": goal_url},
                "baseline_call_id": {"type": "string", "minLength": 1},
                "probe_call_id": {"type": "string", "minLength": 1},
                "browser_call_id": {"type": "string", "minLength": 1},
                "mode": {"type": "string", "enum": ["reflected", "dom"]},
                "input_location": {"type": "string", "enum": ["query", "fragment_query"]},
                "parameter": {"type": "string", "minLength": 1},
                "template_id": {"type": "string", "minLength": 1},
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
            },
            "required": [
                "method",
                "goal_url",
                "baseline_call_id",
                "probe_call_id",
                "browser_call_id",
                "mode",
                "parameter",
                "template_id",
                "probe_id",
            ],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        timeout_s=50,
        url_params=("goal_url",),
    )
