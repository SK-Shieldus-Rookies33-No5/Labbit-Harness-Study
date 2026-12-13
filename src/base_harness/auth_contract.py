"""Shared, secret-free validation for run-local operator authentication."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

OPERATOR_PHP_AUTH_CONTEXT_ID = "ui-phpsessid"
_PHP_SESSION_VALUE = re.compile(r"[A-Za-z0-9,-]{8,128}\Z")
_UNSAFE_URL = re.compile(r"[\x00-\x20\x7f\\]")
_AUTHORITY = re.compile(r"(?:\[[^\]]+\]|[\w.-]+)(?::[0-9]+)?\Z")


class AuthContextError(ValueError):
    """An authentication context or its origin is invalid."""

    # Set by the injector only inside its validation phase, before preparing credential values.
    refused_before_credentials = False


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
