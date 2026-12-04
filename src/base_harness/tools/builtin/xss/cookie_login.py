"""XSS-only browser cookie login, isolated from bearer and BOLA account contracts."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from threading import RLock
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from base_harness.config import CredentialReference, PolicyConfig
from base_harness.tools.auth import AuthContextError, AuthContextStore, canonical_http_origin
from base_harness.tools.transactions import TransactionStore
from base_harness.types import CompactionPolicy, ToolContext, ToolOutput, ToolSpec

from ..common.credential_refs import (
    is_password_input_handle,
    request_contains_secret_variant,
    secret_request_variants,
)
from ..common.browser_login import BrowserLoginError, _enabled_submit, _validated_submit
from ..common.login_activation import activation_selectors
from .document_links import _safe_document_href


class XssCookieLoginError(RuntimeError):
    """An internal stage code only; browser and network text must not reach the model."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True, repr=False)
class CookieLoginResult:
    cookies: httpx.Cookies
    verified_url: str
    anonymous_status: int
    authenticated_status: int
    landing_url: str = ""


def _safe_landing_url(login_page_url: str, candidate: object) -> str:
    """Keep only a value-free, same-origin document path observed after login."""
    if not isinstance(candidate, str):
        return ""
    parsed = _safe_document_href(login_page_url, candidate)
    return candidate if parsed is not None and parsed == (candidate, ()) else ""


def _exact_origin_url(url: str, origin: str, policy: PolicyConfig) -> bool:
    try:
        parts = urlsplit(url)
        return (
            url == url.strip() and parts.scheme == "https"
            and canonical_http_origin(url) == origin
            and parts.username is None and parts.password is None
            and not parts.query and not parts.fragment
            and policy.url_scope_error("url", url) is None
        )
    except (AuthContextError, TypeError, ValueError):
        return False


def _route_allowed(
    method: str, url: str, *, origin: str, login_url: str,
    policy: PolicyConfig, submitted: bool, post_count: int,
) -> bool:
    """Confine login traffic to queryless same-origin GET and one exact POST."""
    try:
        parts = urlsplit(url)
        if (
            parts.scheme != "https" or parts.username is not None
            or parts.password is not None or parts.fragment
            or canonical_http_origin(url) != origin or policy.url_scope_error("url", url)
        ):
            return False
    except (AuthContextError, TypeError, ValueError):
        return False
    if method == "GET":
        return not parts.query
    return method == "POST" and submitted and post_count == 1 and url == login_url


def _capture_cookies(events: list[tuple[str, str]], origin: str) -> httpx.Cookies:
    cookies = httpx.Cookies()
    for response_url, raw in events:
        if canonical_http_origin(response_url) != origin:
            raise XssCookieLoginError("cookie_origin")
        try:
            response = httpx.Response(
                200, request=httpx.Request("GET", response_url),
                headers=[("Set-Cookie", raw)],
            )
            cookies.extract_cookies(response)
        except (httpx.HTTPError, ValueError) as exc:
            raise XssCookieLoginError("cookie_parse") from exc
    if not cookies:
        raise XssCookieLoginError("cookie_absent")
    return cookies


def _protected_json(response: Any) -> bool:
    try:
        content_type = response.header_value("content-type").lower()
        if "application/json" not in content_type:
            return False
        body = response.json()
        if not isinstance(body, dict) or not body or body.get("authenticated") is False:
            return False
        return body.get("authenticated") is True or any(
            isinstance(body.get(name), (str, int)) and bool(str(body[name]))
            for name in ("id", "userId", "username", "loginId", "user_id")
        )
    except Exception:
        return False


def _unique_visible(
    page: Any, selector: str, *, expected_type: str | None = None,
    timeout_ms: int = 10000,
) -> Any:
    try:
        locator = page.locator(selector)
        try:
            locator.wait_for(state="visible", timeout=timeout_ms)
        except Exception as exc:
            raise XssCookieLoginError("form_ambiguous") from exc
        if locator.count() != 1 or not locator.is_visible() or not locator.is_enabled():
            raise XssCookieLoginError("form_ambiguous")
        if expected_type is not None and locator.get_attribute("type") != expected_type:
            raise XssCookieLoginError("form_type")
        return locator
    except XssCookieLoginError:
        raise
    except Exception as exc:
        raise XssCookieLoginError("form_unavailable") from exc


def _prepare_cookie_submit(
    page: Any, args: dict[str, Any], credential: CredentialReference, timeout_ms: int,
) -> Any:
    """Validate the form before filling, then require an enabled submit."""
    user = _unique_visible(page, args["user_selector"], timeout_ms=timeout_ms)
    password = _unique_visible(
        page, args["password_selector"], expected_type="password", timeout_ms=timeout_ms,
    )
    try:
        _, password_handle = _validated_submit(page, args, allow_disabled=True)
    except BrowserLoginError as exc:
        raise XssCookieLoginError("form_ambiguous") from exc
    if not is_password_input_handle(password_handle):
        raise XssCookieLoginError("form_type")
    try:
        user.fill(credential.user_id, timeout=timeout_ms)
        password.fill(credential.password, timeout=timeout_ms)
    except Exception as exc:
        raise XssCookieLoginError("form_unavailable") from exc
    try:
        submit = _enabled_submit(page, args, timeout_ms)
        _, password_handle = _validated_submit(page, args)
    except BrowserLoginError as exc:
        raise XssCookieLoginError("form_ambiguous") from exc
    if not is_password_input_handle(password_handle):
        raise XssCookieLoginError("form_type")
    return submit


def _playwright_cookie_login(
    args: dict[str, Any], credential: CredentialReference, policy: PolicyConfig,
    timeout_s: float,
) -> CookieLoginResult:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise XssCookieLoginError("browser_unavailable") from exc
    origin = credential.origin or ""
    page_url = args["page_url"]
    login_url = args["url"]
    verify_url = args["verification_url"]
    if not all(_exact_origin_url(url, origin, policy) for url in (page_url, login_url, verify_url)):
        raise XssCookieLoginError("outside_scope")
    if page_url == verify_url or login_url == verify_url:
        raise XssCookieLoginError("invalid_verification_url")
    timeout_ms = max(1000, min(10000, int(timeout_s * 1000)))
    state = {"requests": 0, "posts": 0, "submitted": False, "blocked": False, "redirect": False}
    set_cookies: list[tuple[str, str]] = []
    secret_variants = secret_request_variants(credential.password)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            browser_context = browser.new_context(service_workers="block")

            def remember_response(response: Any) -> None:
                try:
                    if canonical_http_origin(response.url) != origin:
                        state["blocked"] = True
                        return
                    if 300 <= response.status < 400:
                        state["redirect"] = True
                    for raw in response.header_values("set-cookie"):
                        set_cookies.append((response.url, raw))
                except Exception:
                    state["blocked"] = True

            browser_context.on("response", remember_response)

            def route_request(route: Any) -> None:
                request = route.request
                state["requests"] += 1
                if request.method == "POST":
                    state["posts"] += 1
                allowed = _route_allowed(
                    request.method, request.url, origin=origin, login_url=login_url,
                    policy=policy, submitted=bool(state["submitted"]),
                    post_count=int(state["posts"]),
                )
                if state["requests"] > 60 or not allowed:
                    state["blocked"] = True
                    route.abort()
                    return
                if request.method != "POST":
                    if request_contains_secret_variant(
                        request.url, request.headers, request.post_data_buffer,
                        secret_variants,
                    ):
                        state["blocked"] = True
                        route.abort()
                        return
                    route.continue_()
                    return
                try:
                    response = route.fetch(max_redirects=0)
                    if 300 <= response.status < 400:
                        state["redirect"] = True
                        route.fulfill(status=502, body=b"")
                    else:
                        for header in response.headers_array:
                            if header["name"].lower() == "set-cookie":
                                set_cookies.append((request.url, header["value"]))
                        route.fulfill(response=response)
                except Exception:
                    state["blocked"] = True
                    route.abort()

            browser_context.route("**/*", route_request)
            if not hasattr(browser_context, "route_web_socket"):
                raise XssCookieLoginError("websocket_guard_unavailable")
            def block_socket(socket: Any) -> None:
                state["blocked"] = True
                socket.close()

            browser_context.route_web_socket("**/*", block_socket)
            page = browser_context.new_page()
            anonymous = page.goto(verify_url, wait_until="domcontentloaded", timeout=timeout_ms)
            if anonymous is None or anonymous.url != verify_url or anonymous.status not in {401, 403}:
                raise XssCookieLoginError("anonymous_verification_failed")
            page.goto(page_url, wait_until="domcontentloaded", timeout=timeout_ms)
            if canonical_http_origin(page.url) != origin:
                raise XssCookieLoginError("outside_scope")
            try:
                activations = activation_selectors(args)
            except ValueError as exc:
                raise XssCookieLoginError("form_activation") from exc
            for selector in activations:
                _unique_visible(page, selector, timeout_ms=timeout_ms).click(timeout=timeout_ms)
                if canonical_http_origin(page.url) != origin:
                    raise XssCookieLoginError("outside_scope")
            submit = _prepare_cookie_submit(page, args, credential, timeout_ms)
            state["submitted"] = True
            with page.expect_response(
                lambda response: response.url == login_url and response.request.method == "POST",
                timeout=timeout_ms,
            ) as pending:
                submit.click(timeout=timeout_ms)
            login_response = pending.value
            if login_response.status != 200 or state["posts"] != 1:
                raise XssCookieLoginError("login_post_failed")
            # The application may perform a client-side navigation after the
            # login response. Capture only its safe path before the JSON
            # verification navigation replaces the page URL.
            try:
                page.wait_for_url(
                    lambda url: str(url) != page_url,
                    timeout=min(timeout_ms, 2500),
                )
            except Exception:
                pass
            landing_url = _safe_landing_url(page_url, page.url)
            verified = page.goto(verify_url, wait_until="domcontentloaded", timeout=timeout_ms)
            if (
                verified is None or verified.url != verify_url or verified.status != 200
                or not _protected_json(verified)
            ):
                raise XssCookieLoginError("session_verification_failed")
            if state["blocked"] or state["redirect"] or state["posts"] != 1:
                raise XssCookieLoginError("blocked_browser_request")
            cookies = _capture_cookies(set_cookies, origin)
            return CookieLoginResult(
                cookies, verify_url, anonymous.status, verified.status, landing_url,
            )
        finally:
            browser.close()


CookieLoginRunner = Callable[
    [dict[str, Any], CredentialReference, PolicyConfig, float], CookieLoginResult
]


def xss_browser_cookie_login_tool(
    auth: AuthContextStore, policy: PolicyConfig, traffic: TransactionStore,
    credentials: Mapping[str, CredentialReference], *,
    runner: CookieLoginRunner = _playwright_cookie_login,
) -> ToolSpec:
    """Register one operator-referenced cookie session after a protected GET."""
    references = dict(credentials)
    ids = sorted(references)
    lock = RLock()
    rejected: set[tuple[str, str, str, str]] = set()

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        if args.get("method") != "POST":
            return ToolOutput("XSS cookie login requires an approved POST", is_error=True)
        credential_id = args.get("credential_id")
        ref = references.get(credential_id) if isinstance(credential_id, str) else None
        if ref is None or not ref.origin:
            return ToolOutput("XSS login requires an operator credential reference", is_error=True)
        origin = ref.origin
        if not all(
            _exact_origin_url(args.get(name, ""), origin, policy)
            for name in ("url", "page_url", "verification_url")
        ):
            return ToolOutput("XSS login URL outside exact credential origin", is_error=True)
        run_id = traffic.cookie_run_id(context.run_id)
        attempt = (run_id, credential_id, args["page_url"], args["url"])
        with lock:
            if attempt in rejected:
                return ToolOutput("identical XSS login attempt was already rejected", is_error=True)
        try:
            auth.begin_xss_cookie_login(run_id, origin, credential_id)
        except AuthContextError:
            return ToolOutput("verified XSS cookie session already exists or login limit reached", is_error=True)
        try:
            traffic.register_run_secrets(context.run_id, ref.user_id, ref.password)
            result = runner(args, ref, policy, context.timeout_s or 30)
            if (
                not isinstance(result, CookieLoginResult)
                or result.verified_url != args["verification_url"]
                or result.anonymous_status not in {401, 403}
                or result.authenticated_status != 200
            ):
                raise XssCookieLoginError("session_verification_failed")
            landing_url = _safe_landing_url(
                args["page_url"], result.landing_url,
            )
            context_id = f"{context.run_id}-xss-cookie-{uuid4().hex}"
            auth.register_xss_cookie_session(
                context_id, run_id=run_id, origin=origin,
                credential_id=credential_id, verification_url=result.verified_url,
                cookies=result.cookies, landing_url=landing_url,
            )
            return ToolOutput(json.dumps({
                "authenticated": True, "auth_context_id": context_id,
                "credential_id": credential_id, "origin": origin,
                "verification_status": 200,
                "landing_url_lead": landing_url or None,
            }))
        except XssCookieLoginError as exc:
            with lock:
                rejected.add(attempt)
            return ToolOutput(f"XSS cookie login failed: {exc.code}", is_error=True)
        except Exception:
            with lock:
                rejected.add(attempt)
            return ToolOutput("XSS cookie login failed: browser_error", is_error=True)
        finally:
            auth.finish_xss_cookie_login(run_id, origin, credential_id)

    return ToolSpec(
        name="xss_browser_cookie_login",
        description=(
            "Log in through one observed HTTPS form with an operator credential_id. "
            "Requires the observed exact login page, POST URL, protected JSON GET URL, "
            "and unique selectors. The POST needs its own exact URL approval. "
            "A 401/403 anonymous GET followed by one approved POST and a 200 authenticated "
            "GET are required. Only an opaque run-local auth_context_id is returned."
        ),
        parameters={
            "type": "object",
            "properties": {
                "credential_id": {"type": "string", "enum": ids},
                "method": {"const": "POST"},
                "page_url": {"type": "string", "minLength": 1},
                "url": {"type": "string", "minLength": 1},
                "verification_url": {"type": "string", "minLength": 1},
                "user_selector": {"type": "string", "minLength": 1},
                "password_selector": {"type": "string", "minLength": 1},
                "submit_selector": {"type": "string", "minLength": 1},
                "form_activation_selectors": {
                    "type": "array", "items": {"type": "string", "minLength": 1},
                    "maxItems": 3,
                },
            },
            "required": [
                "credential_id", "method", "page_url", "url", "verification_url",
                "user_selector", "password_selector", "submit_selector",
            ],
            "additionalProperties": False,
        },
        handler=handler, mutating=True, url_params=("url",), timeout_s=60,
    )


def xss_cookie_session_handoff_tool(
    auth: AuthContextStore, traffic: TransactionStore,
    credentials: Mapping[str, CredentialReference],
) -> ToolSpec:
    """Acquire only an already verified same-run, same-origin XSS cookie session."""
    references = dict(credentials)

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        credential_id = args.get("credential_id")
        ref = references.get(credential_id) if isinstance(credential_id, str) else None
        if ref is None or not ref.origin or args.get("origin") != ref.origin:
            return ToolOutput("No verified XSS cookie session is available", is_error=True)
        try:
            context_id = auth.acquire_xss_cookie_session(
                traffic.cookie_run_id(context.run_id), ref.origin, ref.credential_id,
            )
        except AuthContextError:
            return ToolOutput("No verified XSS cookie session is available", is_error=True)
        return ToolOutput(json.dumps({
            "auth_context_id": context_id, "credential_id": ref.credential_id,
            "origin": ref.origin,
        }))

    return ToolSpec(
        name="xss_cookie_session_handoff",
        description=(
            "Acquire the verified XSS cookie auth_context_id across workers in this run. "
            "The credential reference and exact HTTPS origin must match the login. "
            "No password or cookie value is returned."
        ),
        parameters={
            "type": "object",
            "properties": {
                "credential_id": {"type": "string", "enum": sorted(references)},
                "origin": {"type": "string", "minLength": 1},
            },
            "required": ["credential_id", "origin"],
            "additionalProperties": False,
        },
        handler=handler, compaction=CompactionPolicy(mode="pinned"),
    )
