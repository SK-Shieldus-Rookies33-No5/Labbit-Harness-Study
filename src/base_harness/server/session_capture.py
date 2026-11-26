"""One-time, origin-bound browser cookie capture from a dedicated login browser.

The UI receives only an opaque ticket and non-secret status. The browser context,
cookies and capture worker remain server-local and are never written to disk.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from base_harness.auth_contract import (
    AuthContextError,
    CapturedCookie,
    canonical_http_origin,
    validate_captured_cookies,
    validate_php_session_value,
)

CaptureFunction = Callable[
    [str, threading.Event, threading.Event, threading.Event, float],
    str | tuple[CapturedCookie, ...],
]


class SessionCaptureError(ValueError):
    """A safe, non-secret reason why a browser session cannot be used."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _capture_target(url: str) -> str:
    if not isinstance(url, str) or not 1 <= len(url) <= 2048:
        raise SessionCaptureError("invalid_target", "invalid session capture target")
    try:
        parts = urlsplit(url)
        canonical_http_origin(url)
    except (AuthContextError, ValueError):
        raise SessionCaptureError("invalid_target", "invalid session capture target") from None
    if parts.path and not parts.path.startswith("/"):
        raise SessionCaptureError("invalid_target", "invalid session capture target")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _cookie_reaches_host(cookie: dict[str, Any], host: str, scheme: str) -> bool:
    """Keep only cookies a browser could send to this target origin."""
    domain = cookie.get("domain")
    if not isinstance(domain, str) or not domain:
        return False
    lowered = domain.lower()
    bare = lowered.lstrip(".")
    domain_matches = host == bare or (lowered.startswith(".") and host.endswith("." + bare))
    return domain_matches and (scheme == "https" or not cookie.get("secure"))


def _capture_from_login_browser(
    target: str,
    confirmed: threading.Event,
    cancelled: threading.Event,
    opened: threading.Event,
    timeout_s: float,
    *,
    headless: bool = False,
    operator_action: Callable[[Any], None] | None = None,
) -> tuple[CapturedCookie, ...]:
    """Let the operator navigate normally, then read target-scoped cookies.

    This browser is an interactive login surface, distinct from the scoped
    scanner. It never automatically requests the target.
    """
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise SessionCaptureError("browser_unavailable", "login browser unavailable") from None

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=headless, channel="chrome")
        except PlaywrightError:
            if not Path(playwright.chromium.executable_path).exists():
                raise SessionCaptureError(
                    "browser_unavailable", "login browser unavailable"
                ) from None
            try:
                browser = playwright.chromium.launch(headless=headless)
            except PlaywrightError:
                raise SessionCaptureError(
                    "browser_unavailable", "login browser unavailable"
                ) from None
        try:
            # Interactive authentication can involve other origins and service
            # workers. Only the later Harness scan is limited by target policy.
            context = browser.new_context()
            try:
                page = context.new_page()
                try:
                    target_host = escape(urlsplit(target).netloc)
                    page.set_content(
                        "<!doctype html><html lang='ko'><meta charset='utf-8'>"
                        "<title>LABBIT · 로그인 연결</title>"
                        "<body style='font:16px system-ui;max-width:620px;"
                        "margin:12vh auto;padding:0 24px;line-height:1.7'>"
                        "<h1>로그인 연결</h1>"
                        "<p>주소창에 평소 사용하던 로그인 페이지 주소를 입력하고 "
                        "로그인을 완료하세요. 다른 사이트를 거치는 SSO도 사용할 수 있습니다.</p>"
                        f"<p>점검 대상: <strong>{target_host}</strong></p>"
                        "<p>로그인 후 이 창에서 점검 대상 화면도 열어 세션이 적용되는지 "
                        "확인하세요.</p>"
                        "<p>완료 후 LABBIT 화면으로 돌아가 "
                        "‘로그인 완료 · 연결’을 누르세요.</p></body></html>",
                        wait_until="load",
                    )
                    page.bring_to_front()
                except PlaywrightError:
                    raise SessionCaptureError(
                        "browser_unavailable", "could not open login browser"
                    ) from None
                if cancelled.is_set():
                    raise SessionCaptureError("cancelled", "session capture cancelled")
                opened.set()
                if operator_action is not None:
                    operator_action(page)
                deadline = time.monotonic() + timeout_s
                while not confirmed.is_set():
                    if cancelled.is_set():
                        raise SessionCaptureError("cancelled", "session capture cancelled")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SessionCaptureError("login_timeout", "login confirmation timed out")
                    # Keep Playwright events alive while the operator logs in.
                    page.wait_for_timeout(min(200, max(1, remaining * 1000)))
                if cancelled.is_set():
                    raise SessionCaptureError("cancelled", "session capture cancelled")
                try:
                    target_parts = urlsplit(target)
                    host = target_parts.hostname
                    assert host is not None
                    # Collect every cookie that could reach this exact host,
                    # including cookies scoped to a different path in the same
                    # origin. Later HTTP/browser requests keep each cookie's
                    # original path and Secure attributes.
                    browser_cookies = [
                        cookie for cookie in context.cookies()
                        if _cookie_reaches_host(cookie, host.lower(), target_parts.scheme)
                    ]
                    if not browser_cookies:
                        raise SessionCaptureError(
                            "session_missing", "target browser cookies are missing"
                        )
                    records = tuple(
                        CapturedCookie(
                            name=cookie["name"],
                            value=cookie["value"],
                            # The scan is bound to one exact origin. Narrow any
                            # parent-domain cookie to that target host.
                            domain=host.lower(),
                            path=cookie.get("path", "/"),
                            secure=bool(cookie.get("secure", False)),
                            expires=(
                                cookie["expires"]
                                if cookie.get("expires", -1) > 0 else None
                            ),
                            http_only=bool(cookie.get("httpOnly", False)),
                            same_site=cookie.get("sameSite"),
                            host_only=True,
                        )
                        for cookie in browser_cookies
                    )
                    return validate_captured_cookies(records, canonical_http_origin(target))
                except SessionCaptureError:
                    raise
                except (AuthContextError, KeyError, TypeError, ValueError):
                    raise SessionCaptureError(
                        "session_invalid", "target browser cookies are invalid"
                    ) from None
            finally:
                context.close()
        finally:
            browser.close()


@dataclass(slots=True)
class _Capture:
    ticket: str
    target: str = field(repr=False)
    origin: str
    created_at: float
    status: str = "opening"
    reason_code: str = ""
    waiting_at: float | None = None
    checking_at: float | None = None
    ready_at: float | None = None
    secret: str | tuple[CapturedCookie, ...] | None = field(default=None, repr=False)
    confirmed: threading.Event = field(default_factory=threading.Event, repr=False)
    cancelled: threading.Event = field(default_factory=threading.Event, repr=False)
    opened: threading.Event = field(default_factory=threading.Event, repr=False)
    thread: threading.Thread | None = field(default=None, repr=False)


class LocalSessionCaptureBroker:
    """Coordinate one visible login and one run-local cookie handoff."""

    def __init__(
        self,
        *,
        capture_func: CaptureFunction | None = None,
        login_timeout_s: float = 180.0,
        ready_ttl_s: float = 300.0,
    ) -> None:
        if (
            isinstance(login_timeout_s, bool)
            or not isinstance(login_timeout_s, (int, float))
            or not 0 < login_timeout_s <= 600
            or isinstance(ready_ttl_s, bool)
            or not isinstance(ready_ttl_s, (int, float))
            or not 0 < ready_ttl_s <= 600
        ):
            raise ValueError("capture timeouts must be in (0, 600]")
        self._capture_func = capture_func or _capture_from_login_browser
        self._login_timeout_s = float(login_timeout_s)
        self._ready_ttl_s = float(ready_ttl_s)
        self._lock = threading.Lock()
        self._capture: _Capture | None = None
        self._closed = False

    def _refresh_locked(self, item: _Capture) -> None:
        now = time.monotonic()
        if item.status == "opening" and item.opened.is_set():
            item.status = "waiting"
            item.waiting_at = now
        if item.status == "ready" and item.ready_at is not None:
            if now >= item.ready_at + self._ready_ttl_s:
                item.secret = None
                item.status = "expired"
                item.reason_code = "session_expired"
        elif (
            (item.status == "opening" and now >= item.created_at + 90.0)
            or (
                item.status == "waiting"
                and item.waiting_at is not None
                and now >= item.waiting_at + self._login_timeout_s
            )
            or (
                item.status == "checking"
                and item.checking_at is not None
                and now >= item.checking_at + 60.0
            )
        ):
            item.cancelled.set()
            item.confirmed.set()
            item.status = "expired"
            item.reason_code = "login_timeout"

    def _get_locked(self, ticket: str) -> _Capture:
        item = self._capture
        if not isinstance(ticket, str) or item is None or item.ticket != ticket:
            raise SessionCaptureError("capture_not_found", "session capture unavailable")
        self._refresh_locked(item)
        return item

    @staticmethod
    def _public(item: _Capture) -> dict[str, str]:
        result = {"id": item.ticket, "status": item.status}
        if item.reason_code:
            result["reason_code"] = item.reason_code
        return result

    def start(self, url: str) -> str:
        target = _capture_target(url)
        origin = canonical_http_origin(target)
        with self._lock:
            if self._closed:
                raise SessionCaptureError("capture_closed", "session capture unavailable")
            previous = self._capture
            if previous is not None:
                self._refresh_locked(previous)
                if previous.status in {"opening", "waiting", "checking", "ready"}:
                    raise SessionCaptureError("capture_busy", "session capture already active")
                if previous.thread is not None and previous.thread.is_alive():
                    raise SessionCaptureError("capture_busy", "login browser is still closing")
            item = _Capture(uuid4().hex, target, origin, time.monotonic())
            worker = threading.Thread(target=self._run, args=(item,), daemon=True)
            item.thread = worker
            self._capture = item
            try:
                worker.start()
            except RuntimeError:
                self._capture = None
                raise SessionCaptureError(
                    "browser_unavailable", "login browser unavailable"
                ) from None
            return item.ticket

    def _run(self, item: _Capture) -> None:
        try:
            value = self._capture_func(
                item.target, item.confirmed, item.cancelled, item.opened,
                self._login_timeout_s,
            )
            if isinstance(value, str):
                # Legacy injected capture functions and the manual PHP path
                # retain their existing contract.
                value = validate_php_session_value(value)
            else:
                value = validate_captured_cookies(value, item.origin)
        except SessionCaptureError as exc:
            reason = exc.code
            value = None
        except AuthContextError:
            reason = "session_invalid"
            value = None
        except Exception:
            reason = "capture_failed"
            value = None
        with self._lock:
            if self._capture is not item or self._closed:
                return
            self._refresh_locked(item)
            if item.status in {"cancelled", "expired"}:
                return
            if value is None or not item.confirmed.is_set():
                item.status = "failed"
                item.reason_code = reason if value is None else "confirmation_missing"
            else:
                item.secret = value
                item.ready_at = time.monotonic()
                item.status = "ready"

    def status(self, ticket: str) -> dict[str, str]:
        with self._lock:
            item = self._get_locked(ticket)
            return self._public(item)

    def confirm(self, ticket: str) -> dict[str, str]:
        with self._lock:
            item = self._get_locked(ticket)
            if item.status not in {"waiting", "checking"}:
                raise SessionCaptureError(
                    "capture_not_ready", "login browser is not waiting for confirmation"
                )
            if item.status == "waiting":
                item.status = "checking"
                item.checking_at = time.monotonic()
                item.confirmed.set()
            return self._public(item)

    def cancel(self, ticket: str) -> dict[str, str]:
        with self._lock:
            item = self._get_locked(ticket)
            item.cancelled.set()
            item.confirmed.set()
            item.secret = None
            item.status = "cancelled"
            item.reason_code = "cancelled"
            return self._public(item)

    def consume(self, ticket: str, origin: str) -> str | tuple[CapturedCookie, ...]:
        try:
            canonical = canonical_http_origin(origin)
            parts = urlsplit(origin)
            if parts.path not in {"", "/"} or parts.query or parts.fragment:
                raise AuthContextError("Expected a bare origin")
        except AuthContextError:
            raise SessionCaptureError("invalid_origin", "session origin mismatch") from None
        with self._lock:
            item = self._get_locked(ticket)
            if item.origin != canonical:
                raise SessionCaptureError("invalid_origin", "session origin mismatch")
            if item.status != "ready" or item.secret is None:
                raise SessionCaptureError("capture_not_ready", "session capture is not ready")
            value = item.secret
            item.secret = None
            self._capture = None
            return value

    def close(self) -> None:
        worker: threading.Thread | None = None
        with self._lock:
            if self._closed:
                return
            self._closed = True
            item = self._capture
            if item is not None:
                item.secret = None
                item.cancelled.set()
                item.confirmed.set()
                worker = item.thread
            self._capture = None
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=2.0)
