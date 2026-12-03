"""Generate a self-contained browser probe for one managed XSS attempt."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .store import _PROBE_RE, XssFireError

_HERE = Path(__file__).parent


def _public_base_url(raw: str) -> str:
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) > 2048
        or any(character.isspace() or ord(character) < 32 for character in raw)
    ):
        raise XssFireError("invalid_public_base_url", "collector public URL is required")
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise XssFireError("invalid_public_base_url", "invalid collector URL") from exc
    if (
        parts.scheme not in {"http", "https"}
        or not host
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or port == 0
    ):
        raise XssFireError("invalid_public_base_url", "invalid collector URL")
    if parts.scheme == "http":
        try:
            local = ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = host.lower() in {"localhost", "localhost."}
        if not local:
            raise XssFireError(
                "collector_https_required", "non-local collector URL must use HTTPS"
            )
    normalized = urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))
    return normalized


def probe_script_url(probe_id: str, public_base_url: str) -> str:
    if not isinstance(probe_id, str) or _PROBE_RE.fullmatch(probe_id) is None:
        raise XssFireError("invalid_probe_id", "invalid probe ID")
    return f"{_public_base_url(public_base_url)}/probe/{probe_id}.js"


def build_probe_script(probe_id: str, public_base_url: str) -> bytes:
    """Include html2canvas locally; first callback precedes heavy screenshot work."""
    if not isinstance(probe_id, str) or _PROBE_RE.fullmatch(probe_id) is None:
        raise XssFireError("invalid_probe_id", "invalid probe ID")
    base = _public_base_url(public_base_url)
    vendor = (_HERE / "third_party" / "html2canvas.min.js").read_bytes()
    template = (_HERE / "probe_template.js").read_text(encoding="utf-8")
    script = template.replace("__PROBE_ID_JSON__", json.dumps(probe_id)).replace(
        "__COLLECTOR_BASE_JSON__", json.dumps(base)
    )
    return vendor + b"\n;\n" + script.encode("utf-8")
