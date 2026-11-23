"""Capture one operator-confirmed browser session through the scoped proxy.

The visible browser is used for the operator's login. Its session state is
transferred in memory to a second, short-lived browser context that sends only
the exact target GET through the proxy. The proxy remains the source of the
PHPSESSID registered for the XSS tools.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.proxy_cookie_auth import (
    ProxyCookieCaptureError,
    _capture_target,
    capture_phpsessid_via_proxy,
)


def _safe_navigation_reason(error: Exception, *, blocked_document: bool) -> str:
    if blocked_document:
        return "document_redirect_or_url_changed"
    message = str(error)
    network_code = re.search(r"net::ERR_[A-Z0-9_]+", message)
    if network_code is not None:
        return network_code.group(0)
    return "navigation_timeout" if "Timeout" in message else "browser_navigation_failed"


def _safe_upstream_reason(response: Any) -> str:
    """Classify a proxy failure without exposing its raw exception or URL."""
    try:
        payload = response.json()
    except (ValueError, TypeError):
        return "upstream_http_error"
    if not isinstance(payload, dict) or not isinstance(payload.get("error"), str):
        return "upstream_http_error"
    message = payload["error"]
    if "CERTIFICATE_VERIFY_FAILED" in message or "SSLCertVerificationError" in message:
        return "upstream_certificate_verification_failed"
    if "SSLError" in message:
        return "upstream_tls_handshake_failed"
    if "gaierror" in message:
        return "upstream_dns_failed"
    if "ConnectionRefusedError" in message:
        return "upstream_connection_refused"
    if "RemoteDisconnected" in message or "ConnectionResetError" in message:
        return "upstream_connection_closed"
    if "TimeoutError" in message:
        return "upstream_timeout"
    return "upstream_connection_failed"


def capture_phpsessid_with_browser(
    target_url: str,
    auth_store: AuthContextStore,
    context_id: str,
    *,
    confirm_login: Callable[[Any], None] | None = None,
    headless: bool = False,
    timeout_s: int = 180,
) -> None:
    """Open a dedicated browser for login, then proxy one exact authenticated GET.

    The default login confirmation is an interactive terminal Enter. The
    callback exists for local fixtures and must represent an operator-confirmed
    login; neither a PHPSESSID alone nor an HTTP 200 proves authorization.
    """
    target, _, _, _ = _capture_target(target_url)
    if confirm_login is None and not sys.stdin.isatty():
        raise ProxyCookieCaptureError("interactive terminal is required for browser login")
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise ProxyCookieCaptureError("Playwright browser support is not installed") from exc

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=headless, channel="chrome")
            capture_channel = "chrome"
        except PlaywrightError as chrome_error:
            if not Path(playwright.chromium.executable_path).exists():
                raise ProxyCookieCaptureError(
                    "Chrome or Playwright Chromium is unavailable"
                ) from chrome_error
            try:
                browser = playwright.chromium.launch(headless=headless)
                capture_channel = None
            except PlaywrightError as exc:
                raise ProxyCookieCaptureError("could not start the login browser") from exc
        try:
            login_context = browser.new_context(service_workers="block")
            try:
                page = login_context.new_page()
                try:
                    page.goto(target, wait_until="domcontentloaded", timeout=30_000)
                except PlaywrightError as exc:
                    raise ProxyCookieCaptureError("could not open the target login page") from exc

                if confirm_login is None:
                    print(
                        "열린 전용 브라우저에서 로그인하고 점검 페이지가 보이면 "
                        "터미널로 돌아와 Enter를 누르세요. 취소는 Ctrl-C입니다.",
                        file=sys.stderr,
                    )
                    try:
                        input()
                    except EOFError as exc:
                        raise ProxyCookieCaptureError(
                            "login confirmation needs an interactive terminal"
                        ) from exc
                else:
                    confirm_login(page)

                try:
                    response = page.goto(target, wait_until="domcontentloaded", timeout=30_000)
                except PlaywrightError as exc:
                    raise ProxyCookieCaptureError(
                        "could not reopen the exact target after login"
                    ) from exc
                if response is None or response.status != 200 or response.url != target:
                    raise ProxyCookieCaptureError(
                        "operator session did not return the exact target with HTTP 200"
                    )
                session_cookies = [
                    cookie for cookie in login_context.cookies([target])
                    if cookie.get("name") == "PHPSESSID"
                ]
                if len(session_cookies) != 1:
                    raise ProxyCookieCaptureError(
                        "the confirmed browser page has no unique PHPSESSID"
                    )
                # Replay only the selected session cookie. Other cookies and
                # localStorage from the login browser never enter the proxy.
                session_state = {"cookies": session_cookies, "origins": []}
            finally:
                login_context.close()

            def visit_through_proxy(proxy_url: str, _ca_file: str) -> None:
                launch_options: dict[str, Any] = {
                    "headless": True,
                    "proxy": {"server": proxy_url},
                    # The proxy validates the upstream certificate. This flag
                    # affects only the short-lived exact-target capture browser.
                    "args": ["--ignore-certificate-errors"],
                }
                if capture_channel is not None:
                    launch_options["channel"] = capture_channel
                capture_browser = playwright.chromium.launch(**launch_options)
                try:
                    capture_context = capture_browser.new_context(
                        ignore_https_errors=True,
                        service_workers="block",
                        storage_state=session_state,
                    )
                    try:
                        blocked_document = False

                        def route_exact_get(route: Any) -> None:
                            nonlocal blocked_document
                            request = route.request
                            if (
                                request.url == target
                                and request.method == "GET"
                                and request.resource_type == "document"
                            ):
                                route.continue_()
                            else:
                                if request.resource_type == "document":
                                    blocked_document = True
                                route.abort()

                        capture_context.route("**/*", route_exact_get)
                        capture_page = capture_context.new_page()
                        try:
                            response = capture_page.goto(
                                target, wait_until="commit", timeout=30_000
                            )
                        except PlaywrightError as exc:
                            if auth_store.exists(context_id):
                                return  # Exact 200 HTML already reached the handoff.
                            reason = _safe_navigation_reason(
                                exc, blocked_document=blocked_document
                            )
                            raise ProxyCookieCaptureError(
                                "the browser could not send the exact GET through the proxy "
                                f"({reason})"
                            ) from exc
                        if response is None or response.url != target:
                            raise ProxyCookieCaptureError(
                                "the proxied session did not return the exact target"
                            )
                        if response.status != 200:
                            reason = (
                                _safe_upstream_reason(response)
                                if response.status in {502, 504}
                                else "target_status"
                            )
                            raise ProxyCookieCaptureError(
                                f"the exact proxied target returned HTTP {response.status} "
                                f"({reason})"
                            )
                    finally:
                        capture_context.close()
                finally:
                    capture_browser.close()

            capture_phpsessid_via_proxy(
                target,
                auth_store,
                context_id,
                operator_confirmed=True,
                timeout_s=timeout_s,
                on_ready=visit_through_proxy,
            )
        except PlaywrightError as exc:
            raise ProxyCookieCaptureError("browser session capture failed") from exc
        finally:
            browser.close()
