"""URL normalization for passive inspection of stored HTTP records."""

import re
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

_UNSAFE_URL = re.compile(r"[\x00-\x20\x7f\\]")


def resolve_http_url(raw: str, base: str = "") -> str | None:
    """모호한 authority와 경로 자격 증명을 제외한 절대 HTTP URL을 만든다."""
    if not isinstance(raw, str) or _UNSAFE_URL.search(raw) or raw.startswith("///"):
        return None
    try:
        ref = urlsplit(raw)
        if (ref.scheme or raw.startswith("//")) and not ref.netloc:
            return None
        parts = urlsplit(urljoin(base, raw))
        host = parts.hostname
        if parts.scheme not in {"http", "https"} or not host or parts.username is not None:
            return None
        # An authority must end at the hostname (or IPv6 bracket) and optional port.
        if not re.fullmatch(r"(?:\[[^\]]+\]|[\w.-]+)(?::[0-9]+)?", parts.netloc):
            return None
        if parts.netloc.startswith("[") and ":" not in host:
            return None
        default_port = 443 if parts.scheme == "https" else 80
        authority = f"[{host}]" if ":" in host else host
        port = parts.port
        if port is not None and port != default_port:
            authority += f":{port}"
        path = parts.path or "/"
        decoded_path = unquote(path)
        if ";" in decoded_path or "\\" in decoded_path:
            return None
        return urlunsplit((parts.scheme, authority, path, parts.query, ""))
    except ValueError:
        return None
