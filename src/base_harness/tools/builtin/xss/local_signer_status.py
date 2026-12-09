"""Read-only LabbitSign status bridge for the opt-in XSS browser observer.

The Docker browser requests the Windows host's loopback helper. Its exact
status GET is intercepted, fetched through Docker's fixed host gateway, and
fulfilled with the helper's validated natural status, body, and CORS headers.
No listener is opened, and no credential operation is forwarded.
"""

from __future__ import annotations

import json
import re
import socket
from typing import Any
from urllib.parse import urlsplit


_STATUS = re.compile(r"/status\?nonce=([A-Za-z0-9_-]{16,128})\Z")
_MAX_RESPONSE = 4096
_MAX_BODY = 2048
_TIMEOUT_S = 3.0
_LOOPBACK_HOST = "127.0.0.1:18443"


def _headers(lines: list[bytes]) -> dict[str, str] | None:
    parsed: dict[str, str] = {}
    for line in lines:
        if not line or b":" not in line:
            return None
        raw_name, raw_value = line.split(b":", 1)
        try:
            name = raw_name.decode("ascii").strip().lower()
            value = raw_value.decode("ascii").strip()
        except UnicodeDecodeError:
            return None
        if not re.fullmatch(r"[a-z0-9-]{1,64}", name) or name in parsed:
            return None
        parsed[name] = value
    return parsed


def _normalized_origin(trusted_origin: str) -> str:
    parts = urlsplit(trusted_origin)
    if (
        parts.scheme != "https" or not parts.hostname
        or trusted_origin != f"{parts.scheme}://{parts.netloc}"
        or parts.username is not None or parts.password is not None
    ):
        raise ValueError("trusted_origin must be one canonical HTTPS origin")
    return (
        f"https://{parts.hostname}"
        if parts.port in {None, 443}
        else f"https://{parts.hostname}:{parts.port}"
    )


def _read_response_bounded(sock: socket.socket) -> bytes:
    """Read exactly Content-Length bytes; the helper may keep TCP open."""
    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        chunk = sock.recv(min(4096, _MAX_RESPONSE + 1 - len(raw)))
        if not chunk:
            raise ValueError("upstream response header missing")
        raw.extend(chunk)
        if len(raw) > _MAX_RESPONSE:
            raise ValueError("upstream response exceeds bound")
    header, _, body = bytes(raw).partition(b"\r\n\r\n")
    fields = _headers(header.split(b"\r\n")[1:])
    if fields is None or not fields.get("content-length", "").isdigit():
        raise ValueError("upstream response length missing")
    length = int(fields["content-length"])
    if length > _MAX_BODY or len(header) + 4 + length > _MAX_RESPONSE or len(body) > length:
        raise ValueError("upstream response exceeds bound")
    complete = bytearray(body)
    while len(complete) < length:
        chunk = sock.recv(min(4096, length - len(complete)))
        if not chunk:
            raise ValueError("upstream response truncated")
        complete.extend(chunk)
    return header + b"\r\n\r\n" + bytes(complete)


def _validate_response(
    raw: bytes, method: str, nonce: str, trusted_origin: str,
    *, pna_requested: bool,
) -> tuple[int, dict[str, str], bytes]:
    header, marker, body = raw.partition(b"\r\n\r\n")
    if not marker or len(raw) > _MAX_RESPONSE or len(body) > _MAX_BODY:
        raise ValueError("upstream response exceeds bound")
    lines = header.split(b"\r\n")
    try:
        version, status, _reason = lines[0].decode("ascii").split(" ", 2)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("upstream status line invalid") from exc
    fields = _headers(lines[1:])
    if (
        version not in {"HTTP/1.0", "HTTP/1.1"} or fields is None
        or fields.get("access-control-allow-origin") != trusted_origin
        or not fields.get("content-length", "").isdigit()
        or int(fields["content-length"]) != len(body)
        or any(name in fields for name in (
            "location", "set-cookie", "transfer-encoding",
            "access-control-allow-credentials",
        ))
    ):
        raise ValueError("upstream response headers invalid")
    safe_headers = {"access-control-allow-origin": fields["access-control-allow-origin"]}
    if method == "OPTIONS":
        allowed_methods = {
            value.strip() for value in fields.get("access-control-allow-methods", "").split(",")
        }
        if (
            status != "204" or body or "GET" not in allowed_methods
            or (pna_requested and fields.get("access-control-allow-private-network") != "true")
        ):
            raise ValueError("upstream preflight invalid")
        safe_headers["access-control-allow-methods"] = fields[
            "access-control-allow-methods"
        ]
        if pna_requested:
            safe_headers["access-control-allow-private-network"] = fields[
                "access-control-allow-private-network"
            ]
        return 204, safe_headers, body
    if status != "200" or fields.get("content-type", "").split(";", 1)[0] != "application/json":
        raise ValueError("upstream status response invalid")
    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        document: dict[str, Any] = {}
        for name, value in pairs:
            if name in document:
                raise ValueError("upstream status JSON has duplicate keys")
            document[name] = value
        return document
    try:
        document: Any = json.loads(body, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("upstream status JSON invalid") from exc
    if not (
        isinstance(document, dict)
        and set(document) == {"service", "version", "protocol", "running", "nonce"}
        and document.get("service") == "LabbitSign"
        and isinstance(document.get("version"), str)
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", document["version"]) is not None
        and type(document.get("protocol")) is int and document["protocol"] == 1
        and document.get("running") is True
        and document.get("nonce") == nonce
    ):
        raise ValueError("upstream status JSON schema invalid")
    safe_headers["content-type"] = fields["content-type"]
    return 200, safe_headers, body


def _fetch_status(
    nonce: str, trusted_origin: str, *, method: str = "GET",
    pna_requested: bool = False, upstream_host: str, upstream_port: int,
) -> tuple[int, dict[str, str], bytes]:
    """Fetch a status response using only rebuilt, noncredentialed headers."""
    origin = _normalized_origin(trusted_origin)
    if (
        _STATUS.fullmatch(f"/status?nonce={nonce}") is None
        or method not in {"GET", "OPTIONS"}
        or (pna_requested and method != "OPTIONS")
    ):
        raise ValueError("invalid local status request")
    forwarded = (
        f"{method} /status?nonce={nonce} HTTP/1.1\r\n"
        f"Host: {_LOOPBACK_HOST}\r\n"
        f"Origin: {origin}\r\n"
        "Accept: application/json\r\n"
        + ("Access-Control-Request-Method: GET\r\n" if method == "OPTIONS" else "")
        + ("Access-Control-Request-Private-Network: true\r\n" if pna_requested else "")
        + "Connection: close\r\n\r\n"
    ).encode("ascii")
    with socket.create_connection((upstream_host, upstream_port), _TIMEOUT_S) as upstream:
        upstream.settimeout(_TIMEOUT_S)
        upstream.sendall(forwarded)
        raw_response = _read_response_bounded(upstream)
    return _validate_response(
        raw_response, method, nonce, origin, pna_requested=pna_requested,
    )


def fetch_local_signer_status(
    nonce: str, trusted_origin: str, *, method: str = "GET",
    pna_requested: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    """Use the fixed Docker host gateway, falling back to loopback on native-host DNS miss."""
    try:
        return _fetch_status(
            nonce, trusted_origin, method=method, pna_requested=pna_requested,
            upstream_host="host.docker.internal", upstream_port=18443,
        )
    except socket.gaierror:
        return _fetch_status(
            nonce, trusted_origin, method=method, pna_requested=pna_requested,
            upstream_host="127.0.0.1", upstream_port=18443,
        )
