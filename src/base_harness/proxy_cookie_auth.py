"""One-shot, in-memory PHP session handoff from an operator-controlled proxy.

The ordinary traffic store receives only redacted records. This opt-in bridge
accepts one successful, exact-target GET and registers only its PHPSESSID in an
origin-bound AuthContextStore. No credential is returned to the caller.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from threading import Event, Lock
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from base_harness.config import PolicyConfig
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.traffic import (
    HttpForwardProxy,
    ProxyConfig,
    ProxyCookieObservation,
    TrafficStore,
)

_PHP_SESSION_VALUE = re.compile(r"[A-Za-z0-9,-]{8,128}\Z")


class ProxyCookieCaptureError(ValueError):
    """An operator proxy capture could not produce a scoped session."""


def _capture_target(url: str) -> tuple[str, str, str, str]:
    try:
        parts = urlsplit(url)
        port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
    except (TypeError, ValueError) as exc:
        raise ProxyCookieCaptureError("invalid proxy capture URL") from exc
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or port == 0
        or parts.username is not None
        or parts.password is not None
    ):
        raise ProxyCookieCaptureError("invalid proxy capture URL")
    path = parts.path or "/"
    target = urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))
    origin = f"{parts.scheme}://{parts.netloc}"
    host = f"[{parts.hostname}]:{port}" if ":" in parts.hostname else f"{parts.hostname}:{port}"
    return target, origin, host, path


class ProxyCookieHandoff:
    """Consume one exact-target PHPSESSID without retaining the raw header."""

    def __init__(
        self,
        *,
        run_id: str,
        target_url: str,
        auth_store: AuthContextStore,
        context_id: str,
        expected_marker: str | None,
        operator_confirmed: bool = False,
    ) -> None:
        if expected_marker is None and not operator_confirmed:
            raise ProxyCookieCaptureError(
                "an authenticated marker or operator confirmation is required"
            )
        if expected_marker is not None and (
            not isinstance(expected_marker, str)
            or not 3 <= len(expected_marker) <= 160
            or any(ord(char) < 32 or ord(char) == 127 for char in expected_marker)
        ):
            raise ProxyCookieCaptureError(
                "authenticated page marker must be 3..160 visible characters"
            )
        self.target_url, self.origin, _, _ = _capture_target(target_url)
        self.run_id = run_id
        self.auth_store = auth_store
        self.context_id = context_id
        self.expected_marker = expected_marker
        self._lock = Lock()
        self._ready = Event()
        self._closed = False

    def __call__(self, observation: ProxyCookieObservation) -> None:
        if (
            observation.run_id != self.run_id
            or observation.method != "GET"
            or observation.url != self.target_url
            or observation.status != 200
            or observation.media_type not in {"text/html", "application/xhtml+xml"}
            or (self.expected_marker is not None
                and (observation.body_truncated
                     or self.expected_marker not in observation.body_text))
        ):
            return
        cookie_headers = observation.cookie_headers
        if len(cookie_headers) != 1 or len(cookie_headers[0]) > 4096:
            return
        matches: list[str] = []
        for part in cookie_headers[0].split(";"):
            name, separator, value = part.strip().partition("=")
            if separator and name == "PHPSESSID":
                matches.append(value.strip())
        if len(matches) != 1 or _PHP_SESSION_VALUE.fullmatch(matches[0]) is None:
            return
        with self._lock:
            if self._closed or self._ready.is_set() or self.auth_store.exists(self.context_id):
                return
            try:
                self.auth_store.register(
                    self.context_id,
                    origin=self.origin,
                    headers={"Cookie": f"PHPSESSID={matches[0]}"},
                    operator_static=True,
                )
            except AuthContextError:
                return
            self._ready.set()

    def wait(self, timeout_s: float) -> bool:
        return self._ready.wait(timeout_s)

    def close(self) -> None:
        with self._lock:
            self._closed = True


def capture_phpsessid_via_proxy(
    target_url: str,
    auth_store: AuthContextStore,
    context_id: str,
    *,
    expected_marker: str | None = None,
    operator_confirmed: bool = False,
    timeout_s: int = 180,
    on_ready: Callable[[str, str], None],
) -> None:
    """Wait for an operator to visit the exact GET URL via a scoped local proxy.

    ``on_ready`` receives the loopback proxy URL and temporary CA file path,
    never the Cookie. This helper does not create an authenticated browser; the
    operator routes an existing session through the proxy and trusts that CA.
    """
    if type(timeout_s) is not int or not 1 <= timeout_s <= 600:
        raise ProxyCookieCaptureError("proxy capture timeout must be 1..600 seconds")
    if auth_store.exists(context_id):
        raise ProxyCookieCaptureError("authentication context already exists")
    target, _, host, path = _capture_target(target_url)
    run_id = "xss-cookie-capture-" + uuid4().hex
    handoff = ProxyCookieHandoff(
        run_id=run_id,
        target_url=target,
        auth_store=auth_store,
        context_id=context_id,
        expected_marker=expected_marker,
        operator_confirmed=operator_confirmed,
    )
    policy = PolicyConfig(allowed_hosts=(host,), allowed_url_paths=(path,))
    try:
        with (
            TrafficStore(":memory:") as traffic,
            HttpForwardProxy(
                traffic,
                policy=policy,
                guard=DefaultPolicyGuard(policy),
                run_id=run_id,
                config=ProxyConfig(max_total_requests=8),
                cookie_handoff=handoff,
            ) as proxy,
        ):
            on_ready(proxy.proxy_url, proxy.ca_file)
            if not handoff.wait(timeout_s):
                raise ProxyCookieCaptureError(
                    "no PHPSESSID was captured from the exact authenticated HTML GET"
                )
    except OSError as exc:
        raise ProxyCookieCaptureError("local proxy is unavailable") from exc
    finally:
        handoff.close()
