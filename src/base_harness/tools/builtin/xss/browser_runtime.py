"""Optional, program-owned browser observation for a stored XSS display path.

The model supplies references and a display URL, never observation facts or credentials.
Registration requires an explicit policy and an operator-owned observer that confines
browser networking. No live observer is registered by default.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.cookies import SimpleCookie
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.auth_contract import CapturedCookie
from base_harness.config import PolicyConfig
from base_harness.prompts import load_prompt
from base_harness.redaction import is_sensitive_name, mask_url
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import REFERENCE_KEY, TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .http_chain import (
    _account,
    _json_document,
    _origin,
    _sent_at,
    _write_account_id,
    inspect_http_chain,
)
from .verdict import _canonical_target

if TYPE_CHECKING:
    from .verdict import XssObservationStore

_PROBE_ID = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}\Z")
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
_MAX_REQUESTS = 60
REFLECTED_BROWSER_MAX_REQUESTS = 128
_MIN_OBSERVATION_WINDOW_MS = 1000
_DEFAULT_OBSERVATION_WINDOW_MS = 2500
_ABSENT = "__harness_probe_absent__"
_NULL = "__harness_probe_null__"
_NON_PRIMITIVE = "__harness_non_primitive__"


@dataclass(frozen=True, slots=True)
class BrowserObservationRequest:
    display_url: str
    probe_id: str
    observed_value: str = field(repr=False)
    policy: PolicyConfig = field(repr=False)
    timeout_s: float = 20.0
    max_requests: int = _MAX_REQUESTS
    network_budget: NetworkRequestBudget | None = field(default=None, repr=False, compare=False)
    auth_headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    browser_cookies: tuple[CapturedCookie, ...] = field(default=(), repr=False, compare=False)
    record_blocked_requests: bool = False
    # Stored-GET replay must never turn a queryless display into a query-based write.
    require_queryless_subrequests: bool = False
    # Operator-selected third-party CSS/fonts only; default keeps same-origin scope.
    external_static_origins: tuple[str, ...] = ()
    # Exact CSS/font URLs learned from this reflected/DOM observation's benign
    # browser baseline. A probe can use this list but cannot expand it.
    external_static_urls: tuple[str, ...] = ()
    baseline_control: bool = False
    recovery_group_id: str = ""
    # Stable, opaque worker key. Baseline/probe observations and later templates
    # in one current-run input-check task share one browser traffic quota.
    budget_group_id: str = field(default="", repr=False, compare=False)
    # Operator-declared same-origin GET paths with no query or fragment. These
    # are browser subrequests only; the top-level display target remains scoped.
    repeat_safe_read_paths: tuple[str, ...] = ()
    # Operator-approved same-origin GET API paths that need a bounded query
    # while rendering. This never permits another method, origin, or path.
    repeat_safe_query_paths: tuple[str, ...] = ()
    # Reflected/DOM URL checks may revisit their exact display URL. All other
    # same-origin subrequests must be queryless GETs, including recovered assets.
    exact_display_or_queryless_get: bool = False
    # Operator-approved, exact same-origin font path + numeric version query.
    # Never expands fetch/script requests or browser navigation.
    versioned_font_paths: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class BrowserObservationResult:
    observation_complete: bool
    render_mode: str
    literal_value_visible: bool
    dom_element_created: bool
    probe_executed: bool
    reproduced_after_reload: bool
    probe_before_render: str | int | float | bool | None
    probe_after_render: str | int | float | bool | None
    probe_after_reload: str | int | float | bool | None
    requests_seen: int = 0
    observation_window_ms: int = 0
    blocked_requests: int = 0
    # Path-only, bounded diagnostics. Never include a query, fragment or other origin.
    blocked_request_paths: tuple[str, ...] = ()
    blocked_reason_counts: tuple[tuple[str, int], ...] = ()
    blocked_resource_types: tuple[tuple[str, int], ...] = ()
    blocked_other_origins: tuple[str, ...] = ()
    # In-process recovery candidates from browser-initiated, same-origin GETs.
    # These are never serialized into the public observation or finding.
    recovery_static_paths: tuple[str, ...] = field(default=(), repr=False, compare=False)
    recovery_versioned_font_paths: tuple[str, ...] = field(
        default=(), repr=False, compare=False
    )
    recovery_external_static_urls: tuple[str, ...] = field(
        default=(), repr=False, compare=False
    )
    # Full URL hashes preserve baseline/probe comparison without exposing a
    # third-party query or token in an observation record.
    blocked_font_url_hashes: tuple[str, ...] = field(
        default=(), repr=False, compare=False
    )


BrowserObserver = Callable[[BrowserObservationRequest], BrowserObservationResult]


def _captured_browser_cookie_items(
    cookies: tuple[CapturedCookie, ...], target_url: str
) -> list[dict[str, Any]]:
    """Replay captured cookies with their original browser send and JS scope."""
    target = urlsplit(target_url)
    host = (target.hostname or "").lower()
    if not host or target.scheme not in {"http", "https"}:
        raise ValueError("invalid browser cookie target")
    items: list[dict[str, Any]] = []
    for cookie in cookies:
        domain = cookie.domain.lower().lstrip(".")
        host_only = getattr(cookie, "host_only", not cookie.domain.startswith("."))
        if not domain or not cookie.path.startswith("/") or cookie.path.startswith("//"):
            raise ValueError("invalid captured cookie scope")
        if (host_only and domain != host) or (
            not host_only and host != domain and not host.endswith("." + domain)
        ):
            raise ValueError("captured cookie outside browser target")
        if cookie.secure and target.scheme != "https":
            raise ValueError("secure cookie on an HTTP target")
        item: dict[str, Any] = {
            "name": cookie.name,
            "value": cookie.value,
            "domain": domain if host_only else "." + domain,
            "path": cookie.path,
            "secure": cookie.secure,
            "httpOnly": cookie.http_only,
        }
        if cookie.same_site in {"Strict", "Lax", "None"}:
            item["sameSite"] = cookie.same_site
        if cookie.expires is not None and cookie.expires > 0:
            item["expires"] = cookie.expires
        items.append(item)
    return items


def _opaque_browser_budget_group_id(*parts: str) -> str:
    """Bind a browser quota to trusted run-local identities without exposing URLs."""
    identity = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


class NetworkRequestBudgetExceeded(RuntimeError):
    """An outbound browser request was denied by its bounded traffic budget."""

    reason_code = "XSS_NETWORK_REQUEST_BUDGET_EXHAUSTED"

    def __init__(self, budget: NetworkRequestBudget) -> None:
        snapshot = budget.exhaustion_snapshot()
        self.limit = snapshot["limit"]
        self.used = snapshot["used"]
        self.denied = snapshot["denied"]
        super().__init__("browser network request budget exhausted")


def _safe_primitive(value: Any) -> str | int | float | bool | None:
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return value[:80] if len(value) <= 80 else _NON_PRIMITIVE
    return _NON_PRIMITIVE


def _expected_tag(value: str, probe_id: str) -> str | None:
    match = re.search(r"<([A-Za-z][A-Za-z0-9-]{0,31})\b", value)
    if match is None:
        return None
    tag = match.group(1).lower()
    # In media-source variants the handler belongs to <source>, not the
    # wrapping <audio>/<video> element.
    if tag in {"audio", "video"} and any(
        probe_id in source.group(0)
        for source in re.finditer(r"<source\b[^<>]*>", value, flags=re.IGNORECASE)
    ):
        return "source"
    return tag


def _redacted_url(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


STATIC_ASSET_SUFFIXES = frozenset(
    {
        ".css", ".gif", ".ico", ".jpeg", ".jpg", ".js", ".mjs",
        ".otf", ".png", ".svg", ".ttf", ".webp", ".woff", ".woff2",
    }
)
_RECOVERY_RESOURCE_SUFFIXES = {
    "script": frozenset({".js", ".mjs"}),
    "stylesheet": frozenset({".css"}),
    "image": frozenset({".gif", ".ico", ".jpeg", ".jpg", ".png", ".svg", ".webp"}),
    "font": frozenset({".otf", ".ttf", ".woff", ".woff2"}),
    # Browsers may label favicon requests as "other".
    "other": frozenset({".gif", ".ico", ".jpeg", ".jpg", ".png", ".svg", ".webp"}),
}


def normalize_external_static_origin(value: str) -> str:
    """Accept one exact HTTPS DNS origin without userinfo, path, or query."""
    if not isinstance(value, str) or value != value.strip() or len(value) > 253:
        raise ValueError("external static origin must be an exact HTTPS origin")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ValueError("external static origin must be an exact HTTPS origin") from exc
    host = parts.hostname or ""
    labels = host.split(".")
    try:
        ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("external static origin must use a DNS host")
    if (
        parts.scheme != "https"
        or not host
        or len(labels) < 2
        or any(
            not 1 <= len(label) <= 63
            or re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
            is None
            for label in labels
        )
        or parts.username is not None
        or parts.password is not None
        or parts.path
        or parts.query
        or parts.fragment
        or port not in {None, 443}
    ):
        raise ValueError("external static origin must be an exact HTTPS origin")
    return f"https://{host.lower()}"


def _recoverable_external_static_url(
    url: str, method: str, resource_type: str, probe_id: str,
) -> str | None:
    """Accept one exact, bounded HTTPS CSS/font URL from a benign browser load."""
    if method != "GET" or resource_type not in {"stylesheet", "font"}:
        return None
    try:
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if (
            len(url) > 2048
            or not parts.path.startswith("/")
            or parts.fragment
            or parts.username is not None
            or parts.password is not None
            or normalize_external_static_origin(origin) != origin
            or _url_contains_probe(url, probe_id)
            or any(is_sensitive_name(name) for name, _ in parse_qsl(
                parts.query, keep_blank_values=True
            ))
            or mask_url(url) != url
        ):
            return None
    except ValueError:
        return None
    return url


def _external_request_headers(
    headers: Mapping[str, str], auth_header_names: frozenset[str] = frozenset()
) -> dict[str, str]:
    """Never forward session headers or the target URL as a third-party Referer."""
    return {
        name: value
        for name, value in headers.items()
        if not is_sensitive_name(name)
        and name.lower() not in auth_header_names
        and name.lower() != "referer"
    }


def _diagnostic_path(url: str, display_origin: tuple[str, str, int]) -> str:
    """Keep useful static paths without leaking URL queries or opaque path tokens."""
    try:
        parts = urlsplit(url)
        if _origin(url) != display_origin:
            return "[other-origin]"
        path = parts.path or "/"
        extension = path.rsplit(".", 1)[-1].lower() if "." in path else ""
        if f".{extension}" not in STATIC_ASSET_SUFFIXES:
            return "[redacted-path]"
        segments = []
        for segment in path.split("/"):
            if (
                len(segment) > 48
                or not re.fullmatch(r"[A-Za-z0-9._~-]*", segment)
                or re.fullmatch(r"[0-9a-fA-F]{16,}", segment)
                or re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", segment)
                or re.fullmatch(r"[0-9]{7,}", segment)
            ):
                segments.append("[redacted]")
            else:
                segments.append(segment)
        safe = "/".join(segments)
        return safe[:160] if len(safe) <= 160 else "[long-path]"
    except ValueError:
        return "[invalid-url]"


def _recovery_static_request(
    url: str, method: str, resource_type: str,
    display_origin: tuple[str, str, int], reason: str,
) -> tuple[str, str] | None:
    """Return only exact, bounded static GETs from the observed page."""
    if method != "GET" or resource_type not in _RECOVERY_RESOURCE_SUFFIXES:
        return None
    if reason not in {"path_not_allowed", "query_not_allowed"}:
        return None
    try:
        parts = urlsplit(url)
        path = parts.path
        if (
            _origin(url) != display_origin
            or not 1 <= len(path) <= 256
            or not path.startswith("/")
            or "//" in path
            or any(char in path for char in "%*\\;")
            or any(ord(char) <= 32 or ord(char) == 127 for char in path)
            or any(segment in {".", ".."} for segment in path.split("/"))
            or Path(path).suffix.lower() not in _RECOVERY_RESOURCE_SUFFIXES[resource_type]
            or parts.fragment
        ):
            return None
        if not parts.query:
            return path, ""
        if (
            resource_type == "font"
            and Path(path).suffix.lower() in {".woff", ".woff2", ".ttf"}
            and re.fullmatch(r"v=[0-9]+(?:\.[0-9]+){0,3}", parts.query)
            and len(path + "?" + parts.query) <= 320
        ):
            return path, path + "?" + parts.query
    except ValueError:
        pass
    return None


def _url_contains_probe(url: str, probe_id: str) -> bool:
    """Do not confuse URL reflection with the stored value under observation."""
    decoded = url
    for _ in range(5):
        if probe_id in decoded:
            return True
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    return probe_id in decoded


def _browser_request_allowed(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    display_origin: tuple[str, str, int],
    resource_type: str = "other",
) -> bool:
    return _browser_block_reason(
        request, target, method, display_origin, resource_type
    ) is None


def _versioned_font_request_allowed(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    resource_type: str,
) -> bool:
    """Accept only an exact operator-listed static font version URL."""
    if method != "GET" or resource_type != "font":
        return False
    parts = urlsplit(target)
    return (
        parts.path in request.policy.allowed_url_paths
        and Path(parts.path).suffix.lower() in {".woff", ".woff2", ".ttf"}
        and parts.fragment == ""
        and parts.username is None
        and parts.password is None
        and re.fullmatch(r"v=[0-9]+(?:\.[0-9]+){0,3}", parts.query) is not None
        and f"{parts.path}?{parts.query}" in request.versioned_font_paths
        and request.policy.url_scope_error("url", target) is None
    )


def _browser_block_reason(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    display_origin: tuple[str, str, int],
    resource_type: str = "other",
) -> str | None:
    method = method.upper()
    if method not in _READ_METHODS:
        return "non_read_method"
    try:
        target_origin = _origin(target)
        if target_origin != display_origin:
            if (
                method == "GET"
                and resource_type in {"stylesheet", "font"}
                and not request.require_queryless_subrequests
                and target in request.external_static_urls
                and _recoverable_external_static_url(
                    target, method, resource_type, request.probe_id
                ) is not None
            ):
                return None
            if (
                method == "GET"
                and resource_type in {"stylesheet", "font"}
                and not request.require_queryless_subrequests
                and 0 < len(request.external_static_origins) <= 4
                and target_origin
                in {
                    _origin(normalize_external_static_origin(origin))
                    for origin in request.external_static_origins
                }
                and _recoverable_external_static_url(
                    target, method, resource_type, request.probe_id
                ) is not None
            ):
                return None
            return "other_origin"
        if request.exact_display_or_queryless_get:
            parts = urlsplit(target)
            # Browsers omit fragments from HTTP requests. Preserve the exact
            # display URL's path and query as the only queryful replay.
            display_parts = urlsplit(request.display_url)
            same_display_request = (
                parts.scheme,
                parts.netloc,
                parts.path,
                parts.query,
            ) == (
                display_parts.scheme,
                display_parts.netloc,
                display_parts.path,
                display_parts.query,
            )
            if method != "GET" or (
                not same_display_request and (parts.query or parts.fragment)
                and not _versioned_font_request_allowed(
                    request, target, method, resource_type
                )
                and not (
                    parts.path in request.repeat_safe_query_paths
                    and len(parts.query) <= 512
                    and not parts.fragment
                )
            ):
                return "query_not_allowed"
        if request.policy.url_scope_error("url", target) is not None:
            parts = urlsplit(target)
            if parts.path in request.repeat_safe_query_paths:
                if (
                    method == "GET"
                    and len(parts.query) <= 512
                    and not parts.fragment
                    and parts.username is None
                    and parts.password is None
                ):
                    return None
                return "query_not_allowed"
            if parts.path in request.repeat_safe_read_paths:
                if (
                    method == "GET"
                    and not parts.query
                    and not parts.fragment
                    and parts.username is None
                    and parts.password is None
                ):
                    return None
                return "query_not_allowed"
            return "path_not_allowed"
    except ValueError:
        return "invalid_url"
    if request.require_queryless_subrequests and (
        method != "GET" or (target != request.display_url and urlsplit(target).query)
    ):
        return "query_not_allowed"
    return None


def _browser_route_block_reason(
    request: BrowserObservationRequest,
    target: str,
    method: str,
    display_origin: tuple[str, str, int],
    resource_type: str,
    requests_seen: int,
) -> str | None:
    """Reserve one actual send only after the browser and scope limits pass."""
    if requests_seen > request.max_requests:
        return "request_limit"
    reason = _browser_block_reason(
        request, target, method, display_origin, resource_type
    )
    if reason is not None:
        return reason
    if request.network_budget is not None and not request.network_budget.reserve("browser"):
        return "network_budget_exhausted"
    return None


def _passive_font_blocks_valid(result: BrowserObservationResult) -> bool:
    """Only repeated, GET font loads may be ignored in a positive XSS proof."""
    count = result.blocked_requests
    return (
        type(count) is int
        and count > 0
        and isinstance(result.blocked_font_url_hashes, tuple)
        and len(result.blocked_font_url_hashes) == count
        and all(
            isinstance(value, str)
            and re.fullmatch(r"[0-9a-f]{64}", value) is not None
            for value in result.blocked_font_url_hashes
        )
        and result.blocked_resource_types == (("font", count),)
        and isinstance(result.blocked_reason_counts, tuple)
        and all(
            isinstance(item, tuple)
            and len(item) == 2
            and item[0] in {"other_origin", "path_not_allowed", "query_not_allowed"}
            and type(item[1]) is int
            and item[1] > 0
            for item in result.blocked_reason_counts
        )
        and sum(value for _, value in result.blocked_reason_counts) == count
    )


def _result_valid(
    result: BrowserObservationResult, max_requests: int,
    *, allow_passive_font_blocks: bool = False,
) -> bool:
    if result.observation_complete is not True or result.render_mode not in {
        "html",
        "text",
        "undetermined",
    }:
        return False
    if not isinstance(result.requests_seen, int) or not 2 <= result.requests_seen <= max_requests:
        return False
    if type(result.blocked_requests) is not int or result.blocked_requests < 0:
        return False
    if result.blocked_requests and not (
        allow_passive_font_blocks and _passive_font_blocks_valid(result)
    ):
        return False
    if (
        not isinstance(result.blocked_request_paths, tuple)
        or len(result.blocked_request_paths) > 12
        or any(
            not isinstance(path, str) or len(path) > 160 or "?" in path or "#" in path
            for path in result.blocked_request_paths
        )
    ):
        return False
    if (
        type(result.observation_window_ms) is not int
        or result.observation_window_ms < _MIN_OBSERVATION_WINDOW_MS
        or result.observation_window_ms > 10000
    ):
        return False
    if any(
        type(value) is not bool
        for value in (
            result.literal_value_visible,
            result.dom_element_created,
            result.probe_executed,
            result.reproduced_after_reload,
        )
    ):
        return False
    for value in (
        result.probe_before_render,
        result.probe_after_render,
        result.probe_after_reload,
    ):
        if not (
            value is None
            or type(value) in {str, int, float, bool}
            and (not isinstance(value, str) or len(value) <= 80)
            and (not isinstance(value, float) or math.isfinite(value))
        ):
            return False
    return True


def playwright_browser_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
    """Observe two loads without altering responses or sending non-read requests.

    All browser requests are routed through the same host/path policy. Service workers
    are blocked because their requests can bypass Playwright routing.
    """
    if request.timeout_s < 5:
        raise ValueError("browser observation needs at least 5 seconds")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError("Playwright is not installed; browser observation unavailable") from exc

    display_origin = _origin(request.display_url)
    if (
        display_origin is None
        or request.policy.url_scope_error("display_url", request.display_url) is not None
    ):
        raise ValueError("display URL outside browser scope")
    if len(request.external_static_origins) > 4 or any(
        normalize_external_static_origin(origin) != origin
        for origin in request.external_static_origins
    ):
        raise ValueError("external static origins must be exact HTTPS origins")
    if len(request.external_static_urls) > 16 or any(
        _recoverable_external_static_url(url, "GET", "stylesheet", request.probe_id)
        is None for url in request.external_static_urls
    ):
        raise ValueError("external static URLs must be exact HTTPS CSS/font URLs")
    non_cookie = {
        name: value for name, value in request.auth_headers.items() if name.lower() != "cookie"
    }
    cookie_values = [
        value for name, value in request.auth_headers.items() if name.lower() == "cookie"
    ]
    if cookie_values and request.browser_cookies:
        raise ValueError("browser cookies conflict with a raw Cookie header")
    tag = _expected_tag(request.observed_value, request.probe_id)
    snapshot_name = "__harness_before_" + uuid4().hex
    init_script = (
        f"window[{json.dumps(snapshot_name)}] = "
        f"window[{json.dumps(request.probe_id)}] === undefined ? "
        f"{json.dumps(_ABSENT)} : window[{json.dumps(request.probe_id)}];"
    )
    counts = {"seen": 0, "blocked": 0}
    budget_denied_before = request.network_budget.denied if request.network_budget else 0
    blocked_reasons: dict[str, int] = {}
    blocked_types: dict[str, int] = {}
    blocked_origins: list[str] = []
    blocked_paths: list[str] = []
    recovery_static_paths: list[str] = []
    recovery_versioned_font_paths: list[str] = []
    recovery_external_static_urls: list[str] = []
    blocked_font_url_hashes: list[str] = []
    observation_window_ms = min(
        _DEFAULT_OBSERVATION_WINDOW_MS,
        max(_MIN_OBSERVATION_WINDOW_MS, int(request.timeout_s * 100)),
    )
    navigation_timeout_ms = max(
        1000,
        int((request.timeout_s * 1000 - 2 * observation_window_ms - 2000) / 2),
    )

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True, channel="chrome")
        except Exception as chrome_error:
            if not Path(playwright.chromium.executable_path).exists():
                raise RuntimeError("Chrome or Playwright Chromium unavailable") from chrome_error
            browser = playwright.chromium.launch(headless=True)
        try:
            context = browser.new_context(
                service_workers="block",
                extra_http_headers=non_cookie,
            )
            if request.browser_cookies:
                context.add_cookies(
                    _captured_browser_cookie_items(request.browser_cookies, request.display_url)
                )
            elif cookie_values:
                cookies = SimpleCookie()
                for value in cookie_values:
                    cookies.load(value)
                origin = urlsplit(request.display_url)
                context.add_cookies(
                    [
                        {
                            "name": name,
                            "value": morsel.value,
                            "url": f"{origin.scheme}://{origin.netloc}/",
                        }
                        for name, morsel in cookies.items()
                    ]
                )

            def route_request(route: Any) -> None:
                counts["seen"] += 1
                target = route.request.url
                reason = _browser_route_block_reason(
                    request,
                    target,
                    route.request.method,
                    display_origin,
                    route.request.resource_type,
                    counts["seen"],
                )
                if reason is not None:
                    counts["blocked"] += 1
                    blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1
                    resource_type = route.request.resource_type
                    if resource_type not in {
                        "document", "stylesheet", "script", "image", "font",
                        "xhr", "fetch", "media", "other", "manifest",
                    }:
                        resource_type = "other"
                    blocked_types[resource_type] = blocked_types.get(resource_type, 0) + 1
                    if (
                        route.request.method == "GET"
                        and resource_type == "font"
                        and reason in {
                            "other_origin", "path_not_allowed", "query_not_allowed"
                        }
                        and not _url_contains_probe(target, request.probe_id)
                    ):
                        blocked_font_url_hashes.append(
                            hashlib.sha256(target.encode("utf-8")).hexdigest()
                        )
                    path = _diagnostic_path(target, display_origin)
                    if path not in blocked_paths and len(blocked_paths) < 12:
                        blocked_paths.append(path)
                    recovery = _recovery_static_request(
                        target, route.request.method, resource_type,
                        display_origin, reason,
                    )
                    if recovery is not None:
                        static_path, versioned_font = recovery
                        if (
                            static_path not in recovery_static_paths
                            and len(recovery_static_paths) < 64
                        ):
                            recovery_static_paths.append(static_path)
                        if (
                            versioned_font
                            and versioned_font not in recovery_versioned_font_paths
                            and len(recovery_versioned_font_paths) < 16
                        ):
                            recovery_versioned_font_paths.append(versioned_font)
                    if reason == "other_origin" and len(blocked_origins) < 6:
                        parts = urlsplit(target)
                        origin = f"{parts.scheme}://{parts.netloc}"
                        if (
                            parts.scheme in {"http", "https"}
                            and parts.username is None
                            and parts.password is None
                            and re.fullmatch(r"[A-Za-z0-9.:-]{1,200}", parts.netloc)
                            and origin not in blocked_origins
                        ):
                            blocked_origins.append(origin)
                    if reason == "other_origin" and request.baseline_control:
                        candidate = _recoverable_external_static_url(
                            target, route.request.method, resource_type, request.probe_id
                        )
                        if (
                            candidate is not None
                            and candidate not in recovery_external_static_urls
                            and len(recovery_external_static_urls) < 16
                        ):
                            recovery_external_static_urls.append(candidate)
                    route.abort()
                else:
                    if _origin(target) != display_origin:
                        route.continue_(
                            headers=_external_request_headers(
                                route.request.headers,
                                frozenset(name.lower() for name in request.auth_headers),
                            )
                        )
                    else:
                        route.continue_()

            context.route("**/*", route_request)
            if not hasattr(context, "route_web_socket"):
                raise RuntimeError("Playwright WebSocket routing is required")

            # WebSockets can send state-changing messages outside HTTP method guards.
            def block_websocket(websocket: Any) -> None:
                counts["seen"] += 1
                counts["blocked"] += 1
                blocked_reasons["websocket"] = blocked_reasons.get("websocket", 0) + 1
                blocked_types["websocket"] = blocked_types.get("websocket", 0) + 1
                if "[websocket]" not in blocked_paths and len(blocked_paths) < 12:
                    blocked_paths.append("[websocket]")
                websocket.close()

            context.route_web_socket("**/*", block_websocket)
            page = context.new_page()
            page.add_init_script(script=init_script)

            def load_and_observe(reload: bool) -> tuple[bool, bool, bool, Any, Any]:
                response = (
                    page.reload(wait_until="domcontentloaded", timeout=navigation_timeout_ms)
                    if reload
                    else page.goto(
                        request.display_url,
                        wait_until="domcontentloaded",
                        timeout=navigation_timeout_ms,
                    )
                )
                if (
                    response is None
                    or not 200 <= response.status < 300
                    or not (response.header_value("content-type") or "")
                    .lower()
                    .startswith("text/html")
                    or _origin(page.url) != display_origin
                    or request.policy.url_scope_error("url", page.url) is not None
                    or (counts["blocked"] and not request.record_blocked_requests)
                ):
                    raise RuntimeError("browser navigation incomplete or outside read-only scope")
                page.wait_for_timeout(observation_window_ms)
                if counts["blocked"] and not request.record_blocked_requests:
                    raise RuntimeError("browser made a blocked request during observation")
                before, after, literal, element = page.evaluate(
                    """([probeId, snapshotName, expectedValue, expectedTag,
                          absent, nullValue, other]) => {
                      const primitive = value => {
                        if (value === undefined) return absent;
                        if (value === null) return nullValue;
                        if (['boolean', 'number'].includes(typeof value)) return value;
                        if (typeof value === 'string' && value.length <= 80) return value;
                        return other;
                      };
                      const before = primitive(window[snapshotName]);
                      const after = primitive(window[probeId]);
                      const literalText = !!document.body &&
                        (document.body.innerText || '').includes(expectedValue);
                      const literalControl = Array.from(
                        document.querySelectorAll('input:not([type="hidden"]),textarea')
                      ).some(el => typeof el.value === 'string' &&
                        el.value.includes(expectedValue) && el.getClientRects().length > 0);
                      const literal = literalText || literalControl;
                      const element = !!expectedTag &&
                        Array.from(document.querySelectorAll(expectedTag)).some(el =>
                          Array.from(el.attributes).some(attr => attr.value.includes(probeId)) ||
                          (expectedTag === 'script' && (el.textContent || '').includes(probeId)));
                      return [before, after, literal, element];
                    }""",
                    [
                        request.probe_id,
                        snapshot_name,
                        request.observed_value,
                        tag,
                        _ABSENT,
                        _NULL,
                        _NON_PRIMITIVE,
                    ],
                )
                before, after = _safe_primitive(before), _safe_primitive(after)
                if counts["blocked"] and not request.record_blocked_requests:
                    raise RuntimeError("browser made a blocked request during observation")
                executed = before == _ABSENT and after not in {
                    _ABSENT,
                    _NULL,
                    _NON_PRIMITIVE,
                }
                return bool(literal), bool(element), executed, before, after

            try:
                first = load_and_observe(False)
                second = load_and_observe(True)
                if (
                    request.network_budget is not None
                    and request.network_budget.denied > budget_denied_before
                ):
                    raise NetworkRequestBudgetExceeded(request.network_budget)
                if counts["blocked"] and not request.record_blocked_requests:
                    raise RuntimeError("browser made a blocked request during observation")
            except Exception as exc:
                if (
                    not isinstance(exc, NetworkRequestBudgetExceeded)
                    and request.network_budget is not None
                    and request.network_budget.denied > budget_denied_before
                ):
                    raise NetworkRequestBudgetExceeded(request.network_budget) from exc
                raise
            context.close()
        finally:
            browser.close()

    first_literal, first_element, first_executed, first_before, first_after = first
    second_literal, second_element, second_executed, second_before, second_after = second
    if first_element:
        render_mode = "html"
    elif first_literal:
        render_mode = "text"
    else:
        render_mode = "undetermined"
    return BrowserObservationResult(
        observation_complete=True,
        render_mode=render_mode,
        literal_value_visible=first_literal,
        dom_element_created=first_element,
        probe_executed=first_executed,
        reproduced_after_reload=(
            first_literal == second_literal
            and first_element == second_element
            and first_executed == second_executed
            and second_before == _ABSENT
            and first_after == second_after
        ),
        probe_before_render=None if first_before == _ABSENT else first_before,
        probe_after_render=None if first_after == _ABSENT else first_after,
        probe_after_reload=None if second_after == _ABSENT else second_after,
        requests_seen=counts["seen"],
        observation_window_ms=observation_window_ms,
        blocked_requests=counts["blocked"],
        blocked_request_paths=tuple(blocked_paths),
        blocked_reason_counts=tuple(sorted(blocked_reasons.items())),
        blocked_resource_types=tuple(sorted(blocked_types.items())),
        blocked_other_origins=tuple(blocked_origins),
        recovery_static_paths=tuple(recovery_static_paths),
        recovery_versioned_font_paths=tuple(recovery_versioned_font_paths),
        recovery_external_static_urls=tuple(recovery_external_static_urls),
        blocked_font_url_hashes=tuple(sorted(blocked_font_url_hashes)),
    )


def xss_browser_observe_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    observer: BrowserObserver | None = None,
    *,
    policy: PolicyConfig | None = None,
    auth_store: AuthContextStore | None = None,
) -> ToolSpec:
    """Build an opt-in browser observation ToolSpec."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        # Browser routing alone does not mediate every redirect hop. Never send
        # registered credentials through the implicit, unconstrained transport.
        if observer is None or observer is playwright_browser_observer:
            return ToolOutput("A network-confined operator observer is required", is_error=True)
        if policy is None:
            return ToolOutput("browser policy is required", is_error=True)
        write_id, read_id = arguments["write_call_id"], arguments["read_call_id"]
        if write_id == read_id or any(
            call_id not in context.evidence_ids for call_id in (write_id, read_id)
        ):
            return ToolOutput("Use distinct successful HTTP calls from this run", is_error=True)
        write, read = store.get(context.run_id, write_id), store.get(context.run_id, read_id)
        if (
            write is None
            or read is None
            or any(
                record.get("run_id") != context.run_id
                or record.get("transaction_id") != expected
                or REFERENCE_KEY in record
                for record, expected in ((write, write_id), (read, read_id))
            )
        ):
            return ToolOutput("HTTP transaction missing from this run", is_error=True)
        facts, _ = inspect_http_chain(write, read, store.ids(context.run_id))
        if not all(facts.values()):
            return ToolOutput("Stored XSS HTTP chain is incomplete", is_error=True)

        display_url = arguments["display_url"]
        try:
            parsed = urlsplit(display_url)
            userinfo = parsed.username is not None or parsed.password is not None
        except ValueError:
            return ToolOutput("invalid display URL", is_error=True)
        read_url = (read.get("request") or {}).get("url", "")
        if (
            userinfo
            or _canonical_target(display_url) != display_url
            or (context.scan_target and display_url != context.scan_target)
            or _origin(display_url) != _origin(read_url)
            or policy.url_scope_error("display_url", display_url) is not None
        ):
            return ToolOutput("display URL outside same-origin browser scope", is_error=True)
        probe_id = arguments["probe_id"]
        if not _PROBE_ID.fullmatch(probe_id):
            return ToolOutput("invalid probe identifier", is_error=True)
        if _url_contains_probe(display_url, probe_id):
            return ToolOutput("probe identifier must not appear in display URL", is_error=True)
        read_response = _json_document(((read.get("response") or {}).get("body") or {}).get("text"))
        account_id = _write_account_id(write)
        account = _account(read_response, account_id)
        nickname = account.get("nickname") if account else None
        if not isinstance(nickname, str) or probe_id not in nickname:
            return ToolOutput("probe not found in trusted HTTP nickname", is_error=True)
        read_at = _sent_at(read)
        if read_at is None:
            return ToolOutput("HTTP read timestamp missing", is_error=True)

        registered_id = arguments.get("auth_context_id", "")
        request = read.get("request") or {}
        read_auth_id = request.get("auth_context_id", "")
        if registered_id != read_auth_id:
            return ToolOutput(
                "browser authentication context does not match HTTP read", is_error=True
            )
        raw_headers = request.get("headers") or []
        has_raw_auth = any(
            isinstance(header, dict)
            and str(header.get("name", "")).lower() in {"authorization", "cookie", "x-api-key"}
            for header in raw_headers
        )
        if has_raw_auth and not registered_id:
            return ToolOutput("registered browser auth context required", is_error=True)
        try:
            auth_headers = (
                auth_store.inject(registered_id, display_url, {})
                if registered_id and auth_store is not None
                else {}
            )
            browser_cookies = (
                auth_store.browser_cookies(registered_id, display_url)
                if registered_id and auth_store is not None
                else ()
            )
        except AuthContextError:
            return ToolOutput("browser auth context unavailable or outside scope", is_error=True)
        if registered_id and not auth_headers:
            return ToolOutput("registered browser auth context unavailable", is_error=True)

        current_headers = {name.lower(): value for name, value in auth_headers.items()}
        captured_headers = sorted(
            (header["name"].lower(), header["value"])
            for header in raw_headers
            if header["name"].lower() in current_headers or is_sensitive_name(header["name"])
        )
        if not current_headers or captured_headers != sorted(current_headers.items()):
            return ToolOutput("Browser credentials differ from the stored read", is_error=True)
        if (write.get("request") or {}).get("auth_context_id") != request.get("auth_context_id"):
            return ToolOutput("Stored HTTP authentication contexts differ", is_error=True)

        observation_request = BrowserObservationRequest(
            display_url=display_url,
            probe_id=probe_id,
            observed_value=nickname,
            policy=policy,
            timeout_s=min(context.timeout_s, 20),
            auth_headers={
                name: value for name, value in auth_headers.items()
                if not browser_cookies or name.lower() != "cookie"
            },
            browser_cookies=browser_cookies,
            budget_group_id=_opaque_browser_budget_group_id(context.run_id),
        )
        try:
            result = observer(observation_request)
        except NetworkRequestBudgetExceeded as exc:
            return ToolOutput(
                json.dumps({
                    "reason_code": exc.reason_code,
                    "limit": exc.limit,
                    "used": exc.used,
                    "denied": exc.denied,
                }),
                is_error=True,
            )
        except Exception as exc:
            # The error class is enough for the model; URLs, headers and browser output
            # can contain secrets and must not be reflected into tool logs.
            return ToolOutput(f"browser observation failed: {type(exc).__name__}", is_error=True)
        if not isinstance(result, BrowserObservationResult) or not _result_valid(
            result, observation_request.max_requests
        ):
            return ToolOutput("browser observation incomplete", is_error=True)
        observed_at = datetime.now(UTC)
        if observed_at <= read_at:
            return ToolOutput("browser observation predates HTTP read", is_error=True)
        observation = {
            "write_transaction_id": write_id,
            "source_transaction_id": read_id,
            "account_id": account_id,
            "observed_value": nickname,
            "probe_id": probe_id,
            "display_url": display_url,
            "observed_at": observed_at.isoformat(),
            "render_mode": result.render_mode,
            "literal_value_visible": result.literal_value_visible,
            "dom_element_created": result.dom_element_created,
            "probe_executed": result.probe_executed,
            "reproduced_after_reload": result.reproduced_after_reload,
            "probe_before_render": result.probe_before_render,
            "probe_after_render": result.probe_after_render,
            "probe_after_reload": result.probe_after_reload,
            "observation_complete": True,
            "response_modified": False,
            "devtools_injected": False,
            "auth_context_id": registered_id,
            "requests_seen": result.requests_seen,
            "observation_window_ms": result.observation_window_ms,
            "blocked_requests": result.blocked_requests,
        }
        try:
            observations._record_runtime(context.run_id, context.call_id, observation)
        except ValueError:
            return ToolOutput("duplicate browser observation call ID", is_error=True)
        return ToolOutput(
            json.dumps(
                {
                    "source_kind": "browser_runtime",
                    "observation_call_id": context.call_id,
                    "source_transaction_id": read_id,
                    "display_url": _redacted_url(display_url),
                    "observed_at": observed_at.isoformat(),
                    "observation_complete": True,
                    "render_mode": result.render_mode,
                    "literal_value_visible": result.literal_value_visible,
                    "dom_element_created": result.dom_element_created,
                    "probe_executed": result.probe_executed,
                    "reproduced_after_reload": result.reproduced_after_reload,
                    "requests_seen": result.requests_seen,
                    "observation_window_ms": result.observation_window_ms,
                }
            )
        )

    return ToolSpec(
        name="xss_browser_observe",
        description=load_prompt("tools/xss_browser_observe/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "write_call_id": {"type": "string", "minLength": 1},
                "read_call_id": {"type": "string", "minLength": 1},
                "display_url": {"type": "string", "minLength": 1},
                "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
                "auth_context_id": {"type": "string", "minLength": 1},
            },
            "required": ["write_call_id", "read_call_id", "display_url", "probe_id"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("display_url",),
    )
