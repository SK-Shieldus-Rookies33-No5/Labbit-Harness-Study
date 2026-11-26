"""Shared, secret-free validation for run-local operator authentication."""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

OPERATOR_PHP_AUTH_CONTEXT_ID = "ui-phpsessid"
_PHP_SESSION_VALUE = re.compile(r"[A-Za-z0-9,-]{8,128}\Z")
_UNSAFE_URL = re.compile(r"[\x00-\x20\x7f\\]")
_AUTHORITY = re.compile(r"(?:\[[^\]]+\]|[\w.-]+)(?::[0-9]+)?\Z")
_COOKIE_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}\Z")
_COOKIE_VALUE = re.compile(r"[\x21-\x3a\x3c-\x7e]{0,4096}\Z")
_COOKIE_PATH_UNSAFE = re.compile(r"[\x00-\x20\x7f;]")


class AuthContextError(ValueError):
    """An authentication context or its origin is invalid."""


@dataclass(frozen=True, slots=True)
class CapturedCookie:
    """A browser cookie narrowed to the exact target host for one run."""

    name: str
    value: str = field(repr=False)
    domain: str
    path: str
    secure: bool
    expires: float | None
    http_only: bool = False
    same_site: str | None = None
    host_only: bool = True


def validate_captured_cookies(
    cookies: tuple[CapturedCookie, ...], origin: str
) -> tuple[CapturedCookie, ...]:
    """Reject malformed or overbroad browser cookies without disclosing values."""
    canonical = canonical_http_origin(origin)
    parts = urlsplit(origin)
    if parts.path not in {"", "/"} or parts.query or parts.fragment:
        raise AuthContextError("Expected a bare HTTP origin")
    host = urlsplit(canonical).hostname
    if (
        type(cookies) is not tuple
        or not 1 <= len(cookies) <= 64
        or host is None
    ):
        raise AuthContextError("Invalid captured cookies")
    seen: set[tuple[str, str]] = set()
    now = time.time()
    for cookie in cookies:
        if type(cookie) is not CapturedCookie:
            raise AuthContextError("Invalid captured cookie")
        if (
            type(cookie.name) is not str
            or _COOKIE_NAME.fullmatch(cookie.name) is None
            or type(cookie.value) is not str
            or _COOKIE_VALUE.fullmatch(cookie.value) is None
            or type(cookie.domain) is not str
            or cookie.domain != host
            or type(cookie.path) is not str
            or not cookie.path.startswith("/")
            or len(cookie.path) > 1024
            or _COOKIE_PATH_UNSAFE.search(cookie.path) is not None
            or type(cookie.secure) is not bool
            or type(cookie.http_only) is not bool
            or type(cookie.host_only) is not bool
            or not cookie.host_only
            or (cookie.same_site is not None and type(cookie.same_site) is not str)
            or cookie.same_site not in {None, "Strict", "Lax", "None"}
            or (cookie.secure and parts.scheme != "https")
            or (cookie.name.startswith("__Secure-") and not cookie.secure)
            or (
                cookie.name.startswith("__Host-")
                and (not cookie.secure or cookie.path != "/")
            )
        ):
            raise AuthContextError("Invalid captured cookie")
        if cookie.expires is not None and (
            type(cookie.expires) not in {int, float}
            or not math.isfinite(cookie.expires)
            or cookie.expires <= now
        ):
            raise AuthContextError("Invalid captured cookie expiry")
        key = (cookie.name, cookie.path)
        if key in seen:
            raise AuthContextError("Duplicate captured cookie")
        seen.add(key)
    return cookies


def validate_php_session_value(value: object) -> str:
    """Accept one PHPSESSID value without echoing a rejected secret."""
    if not isinstance(value, str) or _PHP_SESSION_VALUE.fullmatch(value) is None:
        raise AuthContextError("Invalid PHPSESSID value")
    return value


def canonical_http_origin(url: str) -> str:
    """Return the same strict HTTP origin used for context registration."""
    if not isinstance(url, str) or _UNSAFE_URL.search(url) or url.startswith("///"):
        raise AuthContextError("Invalid HTTP origin")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if (
            parts.scheme not in {"http", "https"}
            or not host
            or parts.username is not None
            or parts.password is not None
            or _AUTHORITY.fullmatch(parts.netloc) is None
            or (parts.netloc.startswith("[") and ":" not in host)
            or ";" in unquote(parts.path or "/")
            or "\\" in unquote(parts.path or "/")
        ):
            raise AuthContextError("Invalid HTTP origin")
        port = parts.port
        if port == 0:
            raise AuthContextError("Invalid HTTP origin")
        default_port = 443 if parts.scheme == "https" else 80
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port != default_port:
            authority += f":{port}"
        return f"{parts.scheme}://{authority}"
    except AuthContextError:
        raise
    except ValueError as exc:
        raise AuthContextError("Invalid HTTP origin") from exc
