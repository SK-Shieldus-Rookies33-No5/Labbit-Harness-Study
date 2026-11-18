"""Optional, program-owned browser observation for a stored XSS display path.

The model supplies references and a display URL, never observation facts or credentials.
Registration requires an explicit policy and an operator-owned observer that confines
browser networking. No live observer is registered by default.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.cookies import SimpleCookie
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit, urlunsplit
from uuid import uuid4

from base_harness.config import PolicyConfig
from base_harness.prompts import load_prompt
from base_harness.redaction import is_sensitive_name
from base_harness.tools.auth import AuthContextError, AuthContextStore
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
    auth_headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    record_blocked_requests: bool = False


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


BrowserObserver = Callable[[BrowserObservationRequest], BrowserObservationResult]


def _safe_primitive(value: Any) -> str | int | float | bool | None:
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return value[:80] if len(value) <= 80 else _NON_PRIMITIVE
    return _NON_PRIMITIVE


def _expected_tag(value: str) -> str | None:
    match = re.search(r"<([A-Za-z][A-Za-z0-9-]{0,31})\b", value)
    return match.group(1).lower() if match else None


def _redacted_url(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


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


def _result_valid(result: BrowserObservationResult, max_requests: int) -> bool:
    if result.observation_complete is not True or result.render_mode not in {
        "html",
        "text",
        "undetermined",
    }:
        return False
    if not isinstance(result.requests_seen, int) or not 2 <= result.requests_seen <= max_requests:
        return False
    if type(result.blocked_requests) is not int or result.blocked_requests != 0:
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
    non_cookie = {
        name: value for name, value in request.auth_headers.items() if name.lower() != "cookie"
    }
    cookie_values = [
        value for name, value in request.auth_headers.items() if name.lower() == "cookie"
    ]
    tag = _expected_tag(request.observed_value)
    snapshot_name = "__harness_before_" + uuid4().hex
    init_script = (
        f"window[{json.dumps(snapshot_name)}] = "
        f"window[{json.dumps(request.probe_id)}] === undefined ? "
        f"{json.dumps(_ABSENT)} : window[{json.dumps(request.probe_id)}];"
    )
    counts = {"seen": 0, "blocked": 0}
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
            if cookie_values:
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
                if (
                    counts["seen"] > request.max_requests
                    or route.request.method.upper() not in _READ_METHODS
                    or _origin(target) != display_origin
                    or request.policy.url_scope_error("url", target) is not None
                ):
                    counts["blocked"] += 1
                    route.abort()
                else:
                    route.continue_()

            context.route("**/*", route_request)
            if not hasattr(context, "route_web_socket"):
                raise RuntimeError("Playwright WebSocket routing is required")

            # WebSockets can send state-changing messages outside HTTP method guards.
            def block_websocket(websocket: Any) -> None:
                counts["seen"] += 1
                counts["blocked"] += 1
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
                      const literal = !!document.body &&
                        (document.body.innerText || '').includes(expectedValue);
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

            first = load_and_observe(False)
            second = load_and_observe(True)
            if counts["blocked"] and not request.record_blocked_requests:
                raise RuntimeError("browser made a blocked request during observation")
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
            auth_headers=auth_headers,
        )
        try:
            result = observer(observation_request)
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
