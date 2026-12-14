"""Policy-enforced, bounded HTTP/1.1 forward proxy with durable traffic capture."""

from __future__ import annotations

import base64
import binascii
import hmac
import http.client
import http.server
import io
import ipaddress
import json
import logging
import math
import re
import socket
import sqlite3
import ssl
import time
import zlib
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import Future
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from http import HTTPStatus
from secrets import token_urlsafe
from threading import Lock, Thread, current_thread
from typing import Any, Protocol
from urllib.parse import SplitResult, parse_qsl, quote, urlsplit
from uuid import uuid4

import certifi

from base_harness.bola_post_gate import (
    CORRELATION_HEADERS,
    BolaPostGate,
    prepared_request_digest,
)
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import PolicyConfig
from base_harness.errors import TrafficStoreBusy
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.protocols import PolicyGuard
from base_harness.traffic.store import (
    RECORD_SCHEMA_VERSION,
    TIMING_DEFINITION,
    TrafficError,
    TrafficStore,
    _DuplicateTransaction,
)
from base_harness.traffic.tls import ProxyTLS
from base_harness.types import ScopeSpec, ToolOutput, ToolSpec

CORRELATION_HEADER_RUN_ID = "X-Harness-Run-Id"
CORRELATION_HEADER_INTENT_ID = "X-Harness-Intent-Id"
CORRELATION_HEADER_WORKER_RUN_ID = "X-Harness-Worker-Run-Id"
CORRELATION_HEADER_TRANSACTION_ID = "X-Harness-Transaction-Id"
CORRELATION_HEADER_CALL_ID = "X-Harness-Call-Id"
CORRELATION_HEADER_BINDING_TICKET = "X-Harness-Binding-Ticket"

_INTERNAL_CORRELATION_HEADERS = CORRELATION_HEADERS
_INTERNAL_HEADER_PREFIX = "x-base-harness-"
# Iter67: at most this many live session credentials (one per running sandbox call).
_MAX_SESSIONS = 64
_MAX_SESSION_TRANSACTIONS = 200
_SESSION_USER_PREFIX = "bh-session-"
_SESSION_LABEL_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")


@dataclass(frozen=True, slots=True)
class ProxySessionBinding:
    """Correlation a host-issued proxy session credential stands for.

    A session attributes captures to one worker (`traffic_entries.worker_run_id`) but never
    makes it a trusted sender: no binding ticket, BOLA gate or write-policy approval can be
    claimed with it, so policy sees the request exactly as an unbound proxy client.
    """

    worker_run_id: str
    parent_run_id: str
    intent_id: str
    label: str
    parent_call_id: str = ""


def _session_from_header(value: str) -> tuple[str, str] | None:
    """(user, password) of a `Basic` Proxy-Authorization value; None when malformed."""
    scheme, _, token = value.strip().partition(" ")
    if scheme.lower() != "basic" or not token.strip():
        return None
    try:
        decoded = base64.b64decode(token.strip(), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    user, sep, password = decoded.partition(":")
    return (user, password) if sep and user and password else None


class _NetworkRequestBudget(Protocol):
    def reserve(self, source: str) -> bool: ...
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SUPPORTED_METHODS = _READ_METHODS | _WRITE_METHODS
_HANDLER_CLOSE_TIMEOUT = 4.0


def _upstream_tls_context(ca_file: str | None) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=ca_file)
    if ca_file is None and context.cert_store_stats()["x509_ca"] == 0:
        # Some Python.org macOS installs have no default CA bundle. Keep
        # verification enabled and load public roots only when none exist.
        context.load_verify_locations(cafile=certifi.where())
    return context


@dataclass(frozen=True, slots=True, repr=False)
class ProxyCookieObservation:
    """Ephemeral credentials and response evidence; never serialize or log this."""

    run_id: str
    method: str
    url: str
    status: int
    cookie_headers: tuple[str, ...]
    media_type: str
    body_text: str
    body_truncated: bool


CookieHandoff = Callable[[ProxyCookieObservation], None]
SecretCaptureObserver = Callable[[str, str, dict[str, Any]], None]


_OPAQUE_BINARY_SIGNATURES: dict[str, tuple[bytes, ...]] = {
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "image/gif": (b"GIF87a", b"GIF89a"),
    "application/pdf": (b"%PDF-",),
    "font/woff": (b"wOFF",),
    "font/woff2": (b"wOF2",),
    "font/ttf": (b"\x00\x01\x00\x00",),
    "font/otf": (b"OTTO",),
}


def _opaque_binary_body(body: bytes, media_type: str) -> bool:
    if media_type == "image/webp":
        return len(body) >= 12 and body.startswith(b"RIFF") and body[8:12] == b"WEBP"
    signatures = _OPAQUE_BINARY_SIGNATURES.get(media_type)
    return signatures is not None and any(body.startswith(magic) for magic in signatures)


def _looks_like_opaque_binary(body: bytes) -> bool:
    return any(_opaque_binary_body(body, media_type) for media_type in (
        *_OPAQUE_BINARY_SIGNATURES, "image/webp",
    ))


def _response_text(
    wire_body: bytes, headers: Sequence[tuple[str, str]], charset: str,
    max_decoded_bytes: int,
) -> tuple[str, int, bool]:
    """Decode a complete response for redaction without changing forwarded wire bytes.

    The gzip trailer is checked by zlib. An unknown encoding, corrupt stream,
    invalid text, or decompression beyond the configured cap is not evidence of
    complete secret coverage.
    """
    encodings = [value.strip().lower() for name, value in headers
                 if name.lower() == "content-encoding"]
    if len(encodings) > 1 or (encodings and encodings[0] not in {"identity", "gzip"}):
        return "", 0, True
    decoded = wire_body
    if encodings == ["gzip"]:
        decoder = zlib.decompressobj(zlib.MAX_WBITS | 16)
        output = bytearray()
        try:
            for offset in range(0, len(wire_body), 16_384):
                pending = wire_body[offset : offset + 16_384]
                while pending:
                    piece = decoder.decompress(
                        pending, max_decoded_bytes - len(output) + 1,
                    )
                    output.extend(piece)
                    if len(output) > max_decoded_bytes:
                        return "", 0, True
                    pending = decoder.unconsumed_tail
                    if not pending:
                        break
            if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                return "", 0, True
            decoded = bytes(output)
        except zlib.error:
            return "", 0, True
    if len(decoded) > max_decoded_bytes:
        return "", 0, True
    content_types = [value.lower().split(";", 1)[0].strip()
                     for name, value in headers if name.lower() == "content-type"]
    # Binary media are not candidate sources and secret harvesting has no binary
    # body fields. Accept only an unambiguous type with matching file signature;
    # request and response headers still enter the run-wide secret index.
    if len(content_types) > 1:
        return "", 0, True
    if content_types and (
        content_types[0] in _OPAQUE_BINARY_SIGNATURES
        or content_types[0] == "image/webp"
    ):
        if _opaque_binary_body(decoded, content_types[0]):
            return "", len(decoded), False
        return "", 0, True
    if content_types and content_types[0] in {
        "image/svg+xml", "application/svg+xml",
    } and charset.lower().replace("_", "-") not in {"utf-8", "utf8"}:
        return "", 0, True
    if _looks_like_opaque_binary(decoded) or (
        content_types and (
            (content_types[0].startswith(("image/", "font/"))
             and content_types[0] != "image/svg+xml")
            or content_types[0] == "application/octet-stream"
        )
    ):
        return "", 0, True
    try:
        return decoded.decode(charset, errors="strict"), len(decoded), False
    except (LookupError, UnicodeError):
        return "", 0, True


class ProxyConfigError(TrafficError, ValueError):
    """Raised when proxy configuration or target scope setup is invalid."""


@dataclass(frozen=True, slots=True)
class ProxyConfig:
    """Bounded operational limits for `HttpForwardProxy`."""

    bind_host: str = "127.0.0.1"
    bind_port: int = 0
    allow_non_loopback: bool = False
    max_concurrent_clients: int = 8
    max_request_body_bytes: int = 262_144
    max_response_body_bytes: int = 262_144
    max_header_count: int = 128
    upstream_timeout_s: float = 10.0
    client_timeout_s: float = 10.0
    max_request_duration_s: float = 15.0
    max_total_requests: int | None = None
    upstream_ca_file: str | None = None
    allow_sandbox_in_scope_post: bool = False
    sandbox_only: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.bind_host, str) or not self.bind_host.strip():
            raise ProxyConfigError("bind_host must be a nonempty string")
        if type(self.bind_port) is not int or not (0 <= self.bind_port <= 65535):
            raise ProxyConfigError("bind_port must be an integer between 0 and 65535")
        if type(self.allow_non_loopback) is not bool:
            raise ProxyConfigError("allow_non_loopback must be a boolean")
        for key in (
            "max_concurrent_clients",
            "max_request_body_bytes",
            "max_response_body_bytes",
            "max_header_count",
        ):
            val = getattr(self, key)
            if type(val) is not int or val < 1:
                raise ProxyConfigError(f"{key} must be a positive integer")
        for key in ("upstream_timeout_s", "client_timeout_s", "max_request_duration_s"):
            val = getattr(self, key)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                raise ProxyConfigError(f"{key} must be a finite positive number")
            if val <= 0:
                raise ProxyConfigError(f"{key} must be > 0")
        if self.max_total_requests is not None and (
            type(self.max_total_requests) is not int or self.max_total_requests < 1
        ):
            raise ProxyConfigError("max_total_requests must be None or a positive integer")


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _parse_scope_host(entry: str) -> tuple[str, int | None]:
    if not isinstance(entry, str) or not entry.strip():
        raise ProxyConfigError("allowed_hosts entries must be nonempty strings")
    cleaned = entry.strip()
    if any(ch in cleaned for ch in ("*", "://", "/", "?", "#", "@")):
        raise ProxyConfigError(f"invalid host scope entry {entry!r}")
    parsed = urlsplit(f"//{cleaned}")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ProxyConfigError(f"invalid host scope entry {entry!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ProxyConfigError(f"invalid port in host scope entry {entry!r}") from exc
    return parsed.hostname.lower(), port


def _host_covered_by(host: str, port: int | None, allowed_entries: Sequence[str]) -> bool:
    for entry in allowed_entries:
        allowed_host, allowed_port = _parse_scope_host(entry)
        if allowed_host == host and (allowed_port is None or allowed_port == port):
            return True
    return False


def _format_authority(hostname: str, port: int) -> str:
    host = f"[{hostname}]" if ":" in hostname else hostname
    return f"{host}:{port}" if port != 80 else host


def _canonical_target_url(parts: SplitResult, port: int) -> str:
    """Use one authority spelling before exact policy, gate, digest, and capture checks."""
    host = parts.hostname
    if host is None:
        raise ValueError("target URL is missing host")
    default_port = 443 if parts.scheme == "https" else 80
    authority = f"[{host}]" if ":" in host else host
    if port != default_port:
        authority += f":{port}"
    return parts._replace(netloc=authority, path=parts.path or "/", fragment="").geturl()


def _resolve_allowed_hosts(
    *,
    allowed_hosts: Sequence[str] | None,
    policy: PolicyConfig | None,
    scope: ScopeSpec | None,
) -> tuple[str, ...]:
    if policy is not None:
        base_hosts = tuple(policy.allowed_hosts)
        for entry in base_hosts:
            _parse_scope_host(entry)
        if allowed_hosts is not None:
            narrowed: list[str] = []
            for requested in allowed_hosts:
                host, port = _parse_scope_host(requested)
                if not _host_covered_by(host, port, base_hosts):
                    raise ProxyConfigError(
                        f"allowed_hosts entry {requested!r} widens PolicyConfig.allowed_hosts"
                    )
                narrowed.append(requested.strip())
            base_hosts = tuple(narrowed)
    elif allowed_hosts is not None:
        base_hosts = tuple(entry.strip() for entry in allowed_hosts)
        for entry in base_hosts:
            _parse_scope_host(entry)
    else:
        base_hosts = ()

    if scope is None:
        return base_hosts

    effective = base_hosts
    if scope.allowed_hosts:
        scoped_hosts: list[str] = []
        for requested in scope.allowed_hosts:
            host, port = _parse_scope_host(requested)
            if not _host_covered_by(host, port, base_hosts):
                raise ProxyConfigError(
                    f"scope host {requested!r} is outside configured allowed_hosts"
                )
            scoped_hosts.append(requested)
        effective = tuple(scoped_hosts)

    if scope.target_urls:
        target_hosts: list[str] = []
        seen: set[str] = set()
        for raw_url in scope.target_urls:
            if "*" in raw_url:
                raise ProxyConfigError(f"unsupported wildcard in scope target_url: {raw_url!r}")
            parsed = urlsplit(raw_url)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise ProxyConfigError(f"invalid scope target_url: {raw_url!r}")
            port = (
                parsed.port
                if parsed.port is not None
                else (443 if parsed.scheme == "https" else 80)
            )
            host_lower = parsed.hostname.lower()
            if not _host_covered_by(host_lower, port, effective):
                raise ProxyConfigError(
                    f"scope target_url {raw_url!r} is outside configured allowed_hosts"
                )
            formatted = f"[{host_lower}]:{port}" if ":" in host_lower else f"{host_lower}:{port}"
            if formatted not in seen:
                seen.add(formatted)
                target_hosts.append(formatted)
        if not scope.allowed_hosts:
            effective = tuple(target_hosts)
    return effective


def _connection_header_tokens(headers: Sequence[tuple[str, str]]) -> set[str]:
    extra: set[str] = set()
    for name, value in headers:
        if name.lower() == "connection":
            for token in value.split(","):
                cleaned = token.strip().lower()
                if cleaned:
                    extra.add(cleaned)
    return extra


def _invalid_header_value(name: str, value: str) -> bool:
    if not name or any(ch in name for ch in "\r\n\x00: "):
        return True
    return any(ch in value for ch in "\r\n\x00")


def _build_query_items(query_str: str) -> list[dict[str, Any]]:
    seen: dict[str, int] = {}
    items: list[dict[str, Any]] = []
    for name, value in parse_qsl(query_str, keep_blank_values=True):
        occurrence = seen.get(name, 0)
        items.append({"name": name, "value": value, "occurrence": occurrence})
        seen[name] = occurrence + 1
    return items


class _DeadlineRawSocketIO(io.RawIOBase):
    """RawIOBase enforcing both per-read and cumulative wall-clock socket deadlines."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        deadline: float,
        per_read_timeout_s: float,
        message: str,
    ) -> None:
        super().__init__()
        self._sock = sock
        self._sock._io_refs += 1  # type: ignore[attr-defined]
        self._deadline = deadline
        self._per_read_timeout_s = per_read_timeout_s
        self._message = message

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if self.closed:
            return 0
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(self._message)
        self._sock.settimeout(min(self._per_read_timeout_s, remaining))
        return self._sock.recv_into(buffer)

    def close(self) -> None:
        if not self.closed:
            super().close()
            self._sock._decref_socketios()  # type: ignore[attr-defined]


class _DeadlineHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection whose response reader bounds cumulative duration against slow trickles."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        deadline: float,
        per_read_timeout_s: float,
    ) -> None:
        remaining = max(0.001, deadline - time.monotonic())
        super().__init__(host, port, timeout=min(per_read_timeout_s, remaining))
        self._deadline = deadline
        self._per_read_timeout_s = per_read_timeout_s

    def connect(self) -> None:
        super().connect()
        self.track_socket(self.sock)

    def getresponse(self) -> http.client.HTTPResponse:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("upstream response exceeded proxy deadline")
        if self.sock is not None:
            self.sock.settimeout(min(self._per_read_timeout_s, remaining))
        deadline = self._deadline
        per_read = self._per_read_timeout_s

        class _DeadlineHTTPResponse(http.client.HTTPResponse):
            def __init__(
                self,
                sock: socket.socket,
                debuglevel: int = 0,
                method: str | None = None,
                url: str | None = None,
            ) -> None:
                super().__init__(sock, debuglevel=debuglevel, method=method, url=url)
                old_fp = self.fp
                self.fp = io.BufferedReader(
                    _DeadlineRawSocketIO(
                        sock,
                        deadline=deadline,
                        per_read_timeout_s=per_read,
                        message="upstream response exceeded duration limit",
                    ),
                    buffer_size=8192,
                )
                if old_fp is not None:
                    old_fp.close()

        self.response_class = _DeadlineHTTPResponse
        return super().getresponse()


class _DeadlineHTTPSConnection(_DeadlineHTTPConnection):
    def connect(self) -> None:
        super().connect()
        self.sock.settimeout(
            min(self._per_read_timeout_s, max(0.001, self._deadline - time.monotonic()))
        )
        self.sock = self.tls_context.wrap_socket(
            self.sock, server_hostname=self.host, do_handshake_on_connect=False,
        )
        self.track_socket(self.sock)
        self.sock.do_handshake()


class _ProxyState:
    def __init__(
        self,
        *,
        store: TrafficStore,
        config: ProxyConfig,
        allowed_hosts: tuple[str, ...],
        has_host_allowlist: bool,
        guard: PolicyGuard | None,
        pinned_run_id: str,
        default_intent_id: str,
        default_worker_run_id: str,
        cookie_handoff: CookieHandoff | None,
        secret_capture_observer: SecretCaptureObserver | None,
        network_budget: _NetworkRequestBudget | None,
        bola_post_gate: BolaPostGate | None,
        bola_read_gate: BolaReadGate | None,
    ) -> None:
        self.tls = ProxyTLS()
        self.store = store
        self.config = config
        self.allowed_hosts = allowed_hosts
        self.has_host_allowlist = has_host_allowlist
        self.guard = guard
        self.cookie_handoff = cookie_handoff
        self.secret_capture_observer = secret_capture_observer
        self.network_budget = network_budget
        self.bola_post_gate = bola_post_gate
        self.bola_read_gate = bola_read_gate
        self._lock = Lock()
        self._pinned_run_id = pinned_run_id
        self._default_intent_id = default_intent_id
        self._default_worker_run_id = default_worker_run_id
        self._active_clients = 0
        self._active_sockets: set[socket.socket] = set()
        self._active_threads: set[Thread] = set()
        self._closing = False
        self._total_requests = 0
        self._binding_tickets: dict[
            str, tuple[str, str, str, str, str, str, str, float]
        ] = {}
        # user -> (password, binding, expiry); see `register_session`.
        self._sessions: dict[str, tuple[str, ProxySessionBinding, float]] = {}
        self._session_counters: dict[str, int] = {}
        self._session_transactions: dict[str, list[tuple[str, str, str, int]]] = {}
        self._read_spec = ToolSpec(
            name="http_proxy",
            description="Policy-scoped read-only HTTP forward proxy",
            parameters={
                "type": "object",
                "properties": {"url": {"type": "string"}, "method": {"type": "string"}},
            },
            handler=lambda _args, _ctx: ToolOutput(""),
            mutating=False,
            url_params=("url",),
        )
        self._mutating_spec = ToolSpec(
            name="http_proxy",
            description="Policy-scoped mutating HTTP forward proxy",
            parameters={
                "type": "object",
                "properties": {"url": {"type": "string"}, "method": {"type": "string"}},
            },
            handler=lambda _args, _ctx: ToolOutput(""),
            mutating=True,
            url_params=("url",),
        )

    def try_acquire_client(self, sock: socket.socket) -> bool:
        with self._lock:
            if self._closing or self._active_clients >= self.config.max_concurrent_clients:
                return False
            self._active_clients += 1
            self._active_sockets.add(sock)
            return True

    def register_thread(self, thread: Thread) -> None:
        with self._lock:
            self._active_threads.add(thread)

    def track_socket(self, sock: socket.socket, previous: socket.socket | None = None) -> None:
        with self._lock:
            if self._closing:
                raise ConnectionAbortedError("proxy is closing")
            if previous is not None:
                self._active_sockets.discard(previous)
            self._active_sockets.add(sock)

    def release_client(self, sock: socket.socket, thread: Thread | None = None) -> None:
        with self._lock:
            self._active_sockets.discard(sock)
            if thread is not None:
                self._active_threads.discard(thread)
            if self._active_clients > 0:
                self._active_clients -= 1

    def begin_closing(self) -> tuple[list[Thread], list[socket.socket]]:
        with self._lock:
            self._closing = True
            return list(self._active_threads), list(self._active_sockets)

    def snapshot_active(self) -> tuple[list[Thread], list[socket.socket]]:
        with self._lock:
            return list(self._active_threads), list(self._active_sockets)

    def consume_request_budget(self) -> bool:
        with self._lock:
            limit = self.config.max_total_requests
            if limit is not None and self._total_requests >= limit:
                return False
            if self.network_budget is not None and not self.network_budget.reserve(
                "browser_proxy"
            ):
                return False
            self._total_requests += 1
            return True

    def register_binding_ticket(
        self, worker_run_id: str, transaction_id: str, method: str,
        url: str, request_sha256: str, parent_run_id: str, intent_id: str,
    ) -> str:
        """Register one exact prepared request from the in-process HTTP sender."""
        if (
            not worker_run_id or not transaction_id or not url or not parent_run_id
            or len(request_sha256) != 64
        ):
            raise ValueError("invalid proxy binding ticket")
        with self._lock:
            if self._closing:
                raise RuntimeError("proxy is closing")
            now = time.monotonic()
            self._binding_tickets = {
                token: item for token, item in self._binding_tickets.items()
                if item[7] > now
            }
            if len(self._binding_tickets) >= 256:
                raise RuntimeError("proxy binding ticket capacity exhausted")
            ticket = token_urlsafe(32)
            self._binding_tickets[ticket] = (
                worker_run_id, transaction_id, method.upper(), url,
                request_sha256, parent_run_id, intent_id, now + 30.0,
            )
            return ticket

    def consume_binding_ticket(
        self, ticket: str, worker_run_id: str, transaction_id: str,
        method: str, url: str, request_sha256: str,
        parent_run_id: str, intent_id: str,
    ) -> bool:
        """Consume before policy approval; a wrong request burns the ticket."""
        with self._lock:
            item = self._binding_tickets.pop(ticket, None)
        return bool(
            item is not None and item[7] > time.monotonic()
            and item[:7] == (
                worker_run_id, transaction_id, method.upper(), url, request_sha256,
                parent_run_id, intent_id,
            )
        )

    def revoke_binding_ticket(self, ticket: str) -> None:
        with self._lock:
            self._binding_tickets.pop(ticket, None)

    def register_session(
        self, binding: ProxySessionBinding, ttl_s: float,
    ) -> tuple[str, str]:
        """Issue a (user, password) Basic proxy credential standing for `binding`."""
        if (
            not binding.worker_run_id or not binding.parent_run_id
            or not _SESSION_LABEL_RE.fullmatch(binding.label)
            or not 0 < ttl_s <= 3600
        ):
            raise ValueError("invalid proxy session binding")
        with self._lock:
            if self._closing:
                raise RuntimeError("proxy is closing")
            now = time.monotonic()
            expired = [user for user, item in self._sessions.items() if item[2] <= now]
            for dead_user in expired:
                self._sessions.pop(dead_user, None)
                self._session_counters.pop(dead_user, None)
                self._session_transactions.pop(dead_user, None)
            if len(self._sessions) >= _MAX_SESSIONS:
                raise RuntimeError("proxy session capacity exhausted")
            user = _SESSION_USER_PREFIX + token_urlsafe(12)
            password = token_urlsafe(32)
            self._sessions[user] = (password, binding, now + ttl_s)
            self._session_counters[user] = 0
            self._session_transactions[user] = []
            return user, password

    def close_session(self, user: str) -> tuple[tuple[str, str, str, int], ...]:
        with self._lock:
            self._sessions.pop(user, None)
            self._session_counters.pop(user, None)
            return tuple(self._session_transactions.pop(user, ()))

    def revoke_session(self, user: str) -> None:
        self.close_session(user)

    def next_session_transaction_id(
        self, user: str | None, binding: ProxySessionBinding,
    ) -> str:
        if binding.parent_call_id and user is not None:
            with self._lock:
                seq = self._session_counters.get(user, 0) + 1
                self._session_counters[user] = seq
            return f"{binding.parent_call_id}.http.{seq:04d}"
        return f"{binding.label}-{uuid4().hex}"

    def record_session_transaction(
        self, user: str, transaction_id: str, method: str, url: str, status: int,
    ) -> None:
        with self._lock:
            items = self._session_transactions.get(user)
            if items is not None and len(items) < _MAX_SESSION_TRANSACTIONS:
                items.append((transaction_id, method, url, status))

    def resolve_session(self, header_value: str) -> ProxySessionBinding | None:
        """The live binding of a Proxy-Authorization value; None for any mismatch."""
        parsed = _session_from_header(header_value)
        if parsed is None:
            return None
        user, password = parsed
        with self._lock:
            item = self._sessions.get(user)
        if item is None or item[2] <= time.monotonic():
            return None
        if not hmac.compare_digest(item[0].encode(), password.encode()):
            return None
        return item[1]

    def get_correlation_defaults(self) -> tuple[str, str, str]:
        with self._lock:
            return self._pinned_run_id, self._default_intent_id, self._default_worker_run_id

    def set_correlation_defaults(
        self, *, run_id: str, intent_id: str, worker_run_id: str
    ) -> tuple[str, str, str]:
        with self._lock:
            prev = (self._pinned_run_id, self._default_intent_id, self._default_worker_run_id)
            self._pinned_run_id = run_id
            self._default_intent_id = intent_id
            self._default_worker_run_id = worker_run_id
            return prev

    def check_target_allowed(
        self, method: str, target_url: str, hostname: str, port: int,
        worker_run_id: str = "", transaction_id: str = "",
        session_label: str = "",
    ) -> str | None:
        """`worker_run_id` and `transaction_id` are trusted only from a consumed binding
        ticket (F12, RFC P3); the guard redeems a write-policy ticket by that key alone."""
        upper_method = method.upper()
        if self.has_host_allowlist and not _host_covered_by(
            hostname.lower(), port, self.allowed_hosts
        ):
            return f"target {hostname}:{port} is outside proxy allowed_hosts"

        if (
            upper_method == "POST"
            and session_label == "sandbox"
            and self.config.allow_sandbox_in_scope_post
            and self.has_host_allowlist
        ):
            return None

        is_mutating = upper_method not in _READ_METHODS
        if is_mutating and self.guard is None:
            return (
                f"mutating HTTP method {upper_method} is denied without explicit "
                "PolicyGuard approval"
            )

        if self.guard is not None:
            spec = self._mutating_spec if is_mutating else self._read_spec
            decision = (
                self.guard.check(
                    spec, {"url": target_url, "method": upper_method},
                    worker_run_id=worker_run_id, call_id=transaction_id,
                )
                if isinstance(self.guard, DefaultPolicyGuard)
                else self.guard.check(spec, {"url": target_url, "method": upper_method})
            )
            if not decision.allowed:
                return decision.reason or f"denied by policy rule {decision.rule}"
        return None


def _build_json_error_bytes(status: int, message: str) -> bytes:
    payload = json.dumps({"error": message, "status": status}, ensure_ascii=False).encode("utf-8")
    try:
        reason = HTTPStatus(status).phrase
    except ValueError:
        reason = "Error"
    return (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + payload


class _ProxyHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], state: _ProxyState) -> None:
        self.state = state
        self.request_queue_size = max(16, state.config.max_concurrent_clients * 2)
        super().__init__(server_address, _ProxyRequestHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        """Bound accepted connections and threads BEFORE spawning handlers or reading headers."""
        if not self.state.try_acquire_client(request):
            with suppress(OSError):
                request.settimeout(0.2)
                request.sendall(
                    _build_json_error_bytes(503, "proxy concurrent client limit exceeded")
                )
            self.shutdown_request(request)
            return

        thread = Thread(
            target=self.process_request_thread,
            args=(request, client_address),
            daemon=self.daemon_threads,
            name="base-harness-proxy-client",
        )
        self.state.register_thread(thread)
        try:
            thread.start()
        except Exception:
            self.state.release_client(request, thread)
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        current = current_thread()
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.state.release_client(request, current)


class _ProxyRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _ProxyHTTPServer

    def setup(self) -> None:
        super().setup()
        config = self.server.state.config
        self._request_deadline = getattr(
            self, "_request_deadline", time.monotonic() + config.max_request_duration_s
        )
        old_rfile = self.rfile
        self.rfile = io.BufferedReader(
            _DeadlineRawSocketIO(
                self.connection,
                deadline=self._request_deadline,
                per_read_timeout_s=config.client_timeout_s,
                message="proxy client request exceeded max_request_duration_s",
            ),
            buffer_size=8192,
        )
        if old_rfile is not None:
            old_rfile.close()

    def log_message(self, *_: Any) -> None:
        return

    def handle_one_request(self) -> None:
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if len(self.raw_requestline) > 65536:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self._send_json_error(414, "request URI too long")
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            method_name = f"do_{self.command}"
            if not hasattr(self, method_name):
                self._send_json_error(501, f"unsupported HTTP method {self.command!r}")
                return
            getattr(self, method_name)()
            self.wfile.flush()
        except TimeoutError:
            with suppress(OSError):
                self._send_json_error(408, "proxy client request timed out")
            self.close_connection = True
        except OSError:
            self.close_connection = True

    def do_CONNECT(self) -> None:
        self.close_connection = True
        if hasattr(self, "_tls_target"):
            self._send_json_error(400, "nested CONNECT is not supported")
            return
        try:
            host, port = _parse_scope_host(self.path)
            if port is None or not 1 <= port <= 65535:
                raise ValueError("CONNECT requires an explicit port")
        except ValueError:
            self._send_json_error(400, "invalid CONNECT authority")
            return
        state = self.server.state
        if not self._resolve_session(state, self.headers.get("Proxy-Authorization", "")):
            return
        if state.has_host_allowlist and not _host_covered_by(host, port, state.allowed_hosts):
            self._send_json_error(403, "CONNECT target is outside proxy allowed_hosts")
            return
        context = state.tls.server_context(host)
        self.send_response_only(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        self.connection.settimeout(max(0.001, self._request_deadline - time.monotonic()))
        original = self.connection
        secured = context.wrap_socket(original, server_side=True, do_handshake_on_connect=False)
        try:
            state.track_socket(secured, original)
            secured.do_handshake()
            self.rfile.close()
            self.wfile.close()
            self.connection = self.request = secured
            self._tls_target = (host, port)
            self.setup()
            self.handle_one_request()
        finally:
            self.close_connection = True
            with state._lock:
                state._active_sockets.discard(secured)
            secured.close()

    def do_GET(self) -> None:
        self._handle_forward()

    def do_HEAD(self) -> None:
        self._handle_forward()

    def do_OPTIONS(self) -> None:
        self._handle_forward()

    def do_POST(self) -> None:
        self._handle_forward()

    def do_PUT(self) -> None:
        self._handle_forward()

    def do_PATCH(self) -> None:
        self._handle_forward()

    def do_DELETE(self) -> None:
        self._handle_forward()

    def _send_json_error(self, status: int, message: str, **details: str) -> None:
        self.close_connection = True
        payload = json.dumps(
            {"error": message, "status": status, **details}, ensure_ascii=False,
        ).encode("utf-8")
        try:
            reason = HTTPStatus(status).phrase
        except ValueError:
            reason = "Error"
        self.send_response_only(status, reason)
        if details:
            self.send_header("X-Harness-Storage", details["storage"])
            self.send_header("X-Harness-Dispatch", details["dispatch"])
            self.send_header(
                CORRELATION_HEADER_TRANSACTION_ID, quote(details["transaction_id"], safe=""),
            )
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(payload)

    def _resolve_session(self, state: _ProxyState, header_value: str) -> bool:
        """Bind `_session_binding` from Proxy-Authorization; False after a 407 reply.

        A request without a session claim keeps the legacy unbound behaviour: no header, or
        a Proxy-Authorization that is not a `Basic bh-session-*` credential (it is hop-by-hop
        and stripped as before). A session claim that names no live session (revoked,
        expired, wrong password) is refused with 407 rather than downgraded.
        """
        self._session_binding: ProxySessionBinding | None = None
        self._session_user: str | None = None
        parsed = _session_from_header(header_value) if header_value.strip() else None
        if parsed is None or not parsed[0].startswith(_SESSION_USER_PREFIX):
            return True
        binding = state.resolve_session(header_value)
        if binding is None:
            self._send_proxy_auth_required()
            return False
        self._session_binding = binding
        self._session_user = parsed[0]
        return True

    def _send_proxy_auth_required(self) -> None:
        self.close_connection = True
        payload = json.dumps(
            {"error": "invalid or expired proxy session credential", "status": 407},
        ).encode("utf-8")
        self.send_response_only(407, "Proxy Authentication Required")
        self.send_header("Proxy-Authenticate", 'Basic realm="base-harness"')
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(payload)

    def _handle_forward(self) -> None:
        self.close_connection = True
        state = self.server.state
        with ExitStack() as stack:
            self._process_forward(state, state.config, stack)

    def _storage_failure(self, exc: Exception, transaction_id: str, dispatch: str) -> None:
        busy = isinstance(exc, TrafficStoreBusy)
        logging.getLogger(__name__).error(
            "Proxy storage failure (%s), dispatch=%s", type(exc).__name__, dispatch,
        )
        self._send_json_error(
            503 if busy else 500, "traffic store busy" if busy else "traffic storage failed",
            transaction_id=transaction_id, dispatch=dispatch, storage="failed",
        )

    def _process_forward(self, state: _ProxyState, config: ProxyConfig, stack: ExitStack) -> None:
        method = self.command.upper()
        if method not in _SUPPORTED_METHODS:
            self._send_json_error(501, f"unsupported HTTP method {self.command!r}")
            return

        target = self.path
        tls_target = getattr(self, "_tls_target", None)
        if tls_target and target.startswith("/") and not target.startswith("//"):
            host, port = tls_target
            # CONNECT names the transport endpoint.  The request URL inside
            # that tunnel has no explicit default HTTPS port, and the exact
            # BOLA gates, request digest, and durable capture must all inspect
            # that same application URL.
            authority = f"[{host}]" if ":" in host else host
            if port != 443:
                authority += f":{port}"
            target = f"https://{authority}{target}"
        parsed = urlsplit(target)
        if tls_target:
            try:
                matches = (
                    parsed.scheme == "https"
                    and parsed.hostname == tls_target[0]
                    and (parsed.port or 443) == tls_target[1]
                )
            except ValueError:
                matches = False
            if not matches:
                self._send_json_error(403, "HTTPS target must match CONNECT authority")
                return
        if not parsed.scheme:
            self._send_json_error(400, "forward proxy requires an absolute http:// target URL")
            return
        if parsed.scheme.lower() not in {"http", "https"}:
            self._send_json_error(
                501,
                f"unsupported protocol scheme {parsed.scheme!r}; "
                "only http:// and https:// are supported",
            )
            return
        if not parsed.hostname:
            self._send_json_error(400, "target URL is missing host")
            return
        if parsed.username is not None or parsed.password is not None:
            self._send_json_error(403, "credentials in URL userinfo are denied by proxy policy")
            return
        if parsed.netloc.endswith(":"):
            self._send_json_error(400, "target URL has an empty port")
            return

        try:
            target_port = (
                parsed.port
                if parsed.port is not None
                else (443 if parsed.scheme == "https" else 80)
            )
        except ValueError:
            self._send_json_error(400, "target URL has an invalid port")
            return
        target_host = parsed.hostname
        target_authority = _format_authority(target_host, target_port)
        if parsed.scheme == "https" and target_port == 80:
            target_authority += ":80"

        raw_headers = list(self.headers.items())
        if len(raw_headers) > config.max_header_count:
            self._send_json_error(431, "request header count exceeds proxy limit")
            return
        for h_name, h_value in raw_headers:
            if _invalid_header_value(h_name, h_value):
                self._send_json_error(400, f"invalid request header {h_name!r}")
                return

        host_headers = [val for name, val in raw_headers if name.lower() == "host"]
        if len(host_headers) > 1:
            self._send_json_error(400, "multiple Host headers are not permitted")
            return
        if host_headers:
            host_parsed = urlsplit(f"//{host_headers[0].strip()}")
            try:
                header_port = (
                    host_parsed.port
                    if host_parsed.port is not None
                    else (443 if parsed.scheme == "https" else 80)
                )
            except ValueError:
                self._send_json_error(400, "invalid Host header")
                return
            if (
                not host_parsed.hostname
                or host_parsed.hostname.lower() != target_host.lower()
                or header_port != target_port
            ):
                self._send_json_error(400, "Host header does not match target URL authority")
                return

        # HTTP clients can spell the same authority with an explicit default
        # port (including leading zeroes), while their prepared request URL
        # omits it.  Canonicalize before every exact gate, approval, digest,
        # and durable capture check.  The path and query remain untouched.
        normalized_target_url = _canonical_target_url(parsed, target_port)
        header_lookup = {name.lower(): value.strip() for name, value in raw_headers}
        # A tunnelled request inherits the session its CONNECT presented; a plain one
        # presents its own (an inner Proxy-Authorization is hop-by-hop and never forwarded).
        if not tls_target and not self._resolve_session(
            state, header_lookup.get("proxy-authorization", "")
        ):
            return
        session: ProxySessionBinding | None = getattr(self, "_session_binding", None)
        pinned_run_id, default_intent_id, default_worker_run_id = state.get_correlation_defaults()
        effective_worker_run_id = (
            header_lookup.get(CORRELATION_HEADER_WORKER_RUN_ID.lower()) or default_worker_run_id
        )

        header_run_id = header_lookup.get(CORRELATION_HEADER_RUN_ID.lower(), "")
        if session is not None:
            # The host-issued session, not client headers, names run, worker and intent.
            if (
                header_run_id and header_run_id != session.parent_run_id
                or pinned_run_id and pinned_run_id != session.parent_run_id
            ):
                self._send_json_error(403, "proxy session does not belong to this run")
                return
            effective_run_id = session.parent_run_id
        elif pinned_run_id:
            if header_run_id and header_run_id != pinned_run_id:
                self._send_json_error(
                    403, f"{CORRELATION_HEADER_RUN_ID} does not match proxy's pinned run_id"
                )
                return
            effective_run_id = pinned_run_id
        else:
            effective_run_id = header_run_id
        if not effective_run_id:
            self._send_json_error(
                400, f"missing required {CORRELATION_HEADER_RUN_ID} correlation header"
            )
            return

        effective_intent_id = (
            header_lookup.get(CORRELATION_HEADER_INTENT_ID.lower()) or default_intent_id
        )
        explicit_tx_id = (
            header_lookup.get(CORRELATION_HEADER_TRANSACTION_ID.lower())
            or header_lookup.get(CORRELATION_HEADER_CALL_ID.lower())
            or ""
        )
        transaction_id = explicit_tx_id or f"proxy-{uuid4().hex}"
        session_user: str | None = getattr(self, "_session_user", None)
        if session is not None:
            effective_worker_run_id = session.worker_run_id
            effective_intent_id = session.intent_id
            # Never a client-chosen ID: it cannot collide with or shadow a tool call's capture.
            transaction_id = state.next_session_transaction_id(session_user, session)

        if self.headers.get("Transfer-Encoding"):
            self._send_json_error(400, "Transfer-Encoding on request body is not supported")
            return

        content_lengths = self.headers.get_all("Content-Length") or []
        if len(content_lengths) > 1:
            self._send_json_error(400, "multiple Content-Length headers are not permitted")
            return
        body_length = 0
        if content_lengths:
            try:
                body_length = int(content_lengths[0].strip())
            except ValueError:
                self._send_json_error(400, "invalid Content-Length header")
                return
            if body_length < 0:
                self._send_json_error(400, "negative Content-Length is not permitted")
                return
            if body_length > config.max_request_body_bytes:
                self._send_json_error(413, "request body exceeds proxy max_request_body_bytes")
                return

        req_body = b""
        if body_length > 0:
            try:
                req_body = self._read_exact(body_length)
            except TimeoutError:
                self._send_json_error(408, "timed out reading client request body")
                return
            except ValueError:
                self._send_json_error(400, "incomplete client request body")
                return

        request_digest = prepared_request_digest(
            method, normalized_target_url, raw_headers, req_body
        )
        binding_ticket = header_lookup.get(
            CORRELATION_HEADER_BINDING_TICKET.lower(), ""
        )
        if session is not None:
            if binding_ticket:
                self._send_json_error(403, "a proxy session cannot redeem a binding ticket")
                return
            # Attributed to the session's worker, but policy sees an unbound sender.
            policy_worker_run_id = ""
        elif binding_ticket:
            if not state.consume_binding_ticket(
                binding_ticket, effective_worker_run_id, transaction_id,
                method, normalized_target_url, request_digest,
                effective_run_id, effective_intent_id,
            ):
                self._send_json_error(403, "invalid or spent proxy binding ticket")
                return
            policy_worker_run_id = effective_worker_run_id
        else:
            policy_worker_run_id = ""
            if effective_worker_run_id:
                # Neither client headers nor proxy defaults can create a trusted
                # worker transaction or claim an exact BOLA gate without a ticket.
                effective_worker_run_id = f"untrusted-proxy-{uuid4().hex}"
                effective_intent_id = ""
                transaction_id = f"proxy-{uuid4().hex}"
        deny_reason = state.check_target_allowed(
            method, normalized_target_url, target_host, target_port,
            worker_run_id=policy_worker_run_id,
            transaction_id=transaction_id if policy_worker_run_id else "",
            session_label=session.label if session is not None else "",
        )
        if deny_reason is not None:
            self._send_json_error(403, deny_reason)
            return

        if not state.consume_request_budget():
            self._send_json_error(429, "proxy max_total_requests budget exceeded")
            return

        read_gate = state.bola_read_gate
        if read_gate is not None and not read_gate.check_proxy(
            policy_worker_run_id, transaction_id, method, normalized_target_url,
            tuple(raw_headers), req_body, reserve=True,
        ):
            self._send_json_error(403, "exact BOLA read case grant required")
            return

        gate = state.bola_post_gate
        if gate is not None and not gate.check(
            channel="proxy", run_id=policy_worker_run_id, call_id=transaction_id,
            method=method, url=normalized_target_url, headers=raw_headers, body=req_body,
            reserve_proxy=True,
        ):
            self._send_json_error(403, "exact observed POST case grant required")
            return
        gated_post = (
            gate is not None and method == "POST"
            and (grant := gate.grant_for(policy_worker_run_id, transaction_id)) is not None
            and grant.url == normalized_target_url
        )
        dynamic_hop = _connection_header_tokens(raw_headers)
        strip_names = (
            _HOP_BY_HOP_HEADERS
            | _INTERNAL_CORRELATION_HEADERS
            | dynamic_hop
            | {
                "host",
                "content-length",
            }
        )
        forwarded_headers: list[tuple[str, str]] = [("Host", target_authority)]
        for name, value in raw_headers:
            lowered = name.lower()
            if lowered in strip_names or lowered.startswith(_INTERNAL_HEADER_PREFIX):
                continue
            forwarded_headers.append((name, value))
        if req_body or method in {"POST", "PUT", "PATCH"}:
            forwarded_headers.append(("Content-Length", str(len(req_body))))
        forwarded_headers.append(("Connection", "close"))

        upstream_path = parsed.path or "/"
        if parsed.query:
            upstream_path = f"{upstream_path}?{parsed.query}"

        req_charset = self.headers.get_content_charset() or "utf-8"
        req_body_text = req_body.decode(req_charset, errors="replace") if req_body else ""
        body_state = "not_applicable" if not req_body and method in _READ_METHODS else "captured"
        record: dict[str, Any] = {
            "schema_version": RECORD_SCHEMA_VERSION,
            "transaction_id": transaction_id,
            "run_id": effective_run_id,
            "intent_id": effective_intent_id,
            "worker_run_id": effective_worker_run_id,
            "request": {
                "method": method,
                "url": normalized_target_url,
                "headers": [{"name": name, "value": value} for name, value in forwarded_headers],
                "query": _build_query_items(parsed.query),
                "body": {
                    "state": body_state,
                    "text": req_body_text,
                    "bytes": len(req_body),
                    "truncated": False,
                },
            },
            "response": None,
            "timing": {"duration_ms": 0, "definition": TIMING_DEFINITION},
            "execution": {
                "sent_at": datetime.now(UTC).isoformat(),
                "proxy_request_sha256": request_digest,
                "sender_binding_verified": bool(policy_worker_run_id),
                **({"session_binding": session.label} if session is not None else {}),
                "upstream_dispatched": False,
                "redirects": [],
                "error": None,
                "timeout": False,
            },
        }

        started = time.monotonic()
        upstream_deadline = min(self._request_deadline, started + config.upstream_timeout_s)
        connection_type = (
            _DeadlineHTTPSConnection if parsed.scheme == "https" else _DeadlineHTTPConnection
        )
        conn = connection_type(
            target_host,
            target_port,
            deadline=upstream_deadline,
            per_read_timeout_s=config.upstream_timeout_s,
        )
        if isinstance(conn, _DeadlineHTTPSConnection):
            conn.tls_context = _upstream_tls_context(config.upstream_ca_file)
        upstream_status = 502
        upstream_reason = "Bad Gateway"
        relay_headers: list[tuple[str, str]] = []
        upstream_body = b""
        upstream_content_length: str | None = None
        upstream_succeeded = False
        unsafe_encoded_response = False
        response: http.client.HTTPResponse | None = None
        reservation = None
        upstream_socket = None

        def track_socket(sock: socket.socket) -> None:
            nonlocal upstream_socket
            state.track_socket(sock, upstream_socket)
            upstream_socket = sock

        conn.track_socket = track_socket

        try:
            conn.putrequest(
                method,
                upstream_path,
                skip_host=True,
                skip_accept_encoding=True,
            )
            for name, value in forwarded_headers:
                conn.putheader(name, value)
            with state._lock:
                if state._closing:
                    return
            try:
                reservation = stack.enter_context(
                    state.store._reserve_proxy(
                        effective_run_id, effective_worker_run_id, transaction_id,
                    )
                )
            except _DuplicateTransaction as exc:
                self._send_json_error(409, str(exc))
                return
            except (TrafficStoreBusy, TrafficError, sqlite3.Error, OSError, ValueError) as exc:
                self._storage_failure(exc, transaction_id, "not_sent")
                return

            with state._lock:
                if state._closing:
                    return
            conn.connect()
            with state._lock:
                if state._closing:
                    return
                reservation.wire_started = True
            conn.endheaders()
            if req_body:
                conn.send(req_body)
            if read_gate is not None:
                read_gate.proxy_dispatched(effective_worker_run_id, transaction_id)
            if gated_post:
                gate.attest_proxy_dispatch(
                    effective_worker_run_id, transaction_id, request_digest
                )
            record["execution"]["sent_at"] = datetime.now(UTC).isoformat()
            record["execution"]["upstream_dispatched"] = True

            response = conn.getresponse()
            upstream_status = response.status
            upstream_reason = response.reason or ""
            resp_headers_raw = response.getheaders()
            resp_hop = _HOP_BY_HOP_HEADERS | _connection_header_tokens(resp_headers_raw)
            for name, value in resp_headers_raw:
                lowered = name.lower()
                if lowered == "content-length":
                    upstream_content_length = value
                    continue
                if lowered in resp_hop:
                    continue
                relay_headers.append((name, value))

            no_body_status = upstream_status in {204, 205, 304} or 100 <= upstream_status < 200
            body_expected = method != "HEAD" and not no_body_status
            resp_truncated = False
            incomplete = False
            if body_expected:
                expected = response.length
                upstream_body, resp_truncated = self._read_capped_response(
                    response, config.max_response_body_bytes
                )
                incomplete = (
                    expected is not None and not resp_truncated and len(upstream_body) < expected
                )
                resp_truncated |= incomplete
            resp_charset = response.headers.get_content_charset() or "utf-8"
            if body_expected:
                body_text, decoded_bytes, decode_incomplete = _response_text(
                    upstream_body, resp_headers_raw, resp_charset,
                    config.max_response_body_bytes,
                )
                # A capped or invalid compressed wire body must not reach an
                # auto-decompressing client: a tiny wire body can expand far
                # beyond that client's response limit before it can stop.
                unsafe_encoded_response = (
                    state.secret_capture_observer is not None
                    and (resp_truncated or decode_incomplete)
                ) and any(
                    name.lower() == "content-encoding"
                    and value.strip().lower() != "identity"
                    for name, value in resp_headers_raw
                )
            else:
                # Content-Encoding describes a representation, not an on-wire
                # body for HEAD or a status that forbids one.
                body_text, decoded_bytes, decode_incomplete = "", 0, False
            record["response"] = {
                "status": upstream_status,
                "reason": upstream_reason,
                "http_version": f"HTTP/{response.version // 10}.{response.version % 10}",
                "headers": [{"name": name, "value": value} for name, value in resp_headers_raw],
                "body": {
                    "state": "captured",
                    "text": body_text,
                    "bytes": decoded_bytes,
                    "truncated": resp_truncated or decode_incomplete,
                },
            }
            if incomplete:
                raise http.client.IncompleteRead(upstream_body, expected - len(upstream_body))
            upstream_succeeded = True
        except TimeoutError as exc:
            record["execution"]["timeout"] = True
            record["execution"]["error"] = f"{type(exc).__name__}: {exc}"
            upstream_status = 504
            upstream_reason = "Gateway Timeout"
        except (OSError, http.client.HTTPException) as exc:
            record["execution"]["error"] = f"{type(exc).__name__}: {exc}"
            upstream_status = 502
            upstream_reason = "Bad Gateway"
        finally:
            with ExitStack() as cleanup:
                if upstream_socket is not None:
                    with state._lock:
                        state._active_sockets.discard(upstream_socket)
                cleanup.callback(conn.close)
                if response is not None:
                    cleanup.callback(response.close)
                if read_gate is not None:
                    if reservation is not None and reservation.wire_started:
                        # Even a partial header write may have reached upstream.
                        read_gate.dispatched(effective_worker_run_id, transaction_id)
                    else:
                        read_gate.release_proxy_before_send(effective_worker_run_id, transaction_id)

        if reservation is None:
            self._send_json_error(upstream_status, upstream_reason)
            return
        if not reservation.wire_started:
            with state._lock:
                if state._closing:
                    return
        record["timing"]["duration_ms"] = int((time.monotonic() - started) * 1000)

        try:
            state.store.append(
                run_id=effective_run_id,
                intent_id=effective_intent_id,
                worker_run_id=effective_worker_run_id,
                record=record,
                source="proxy",
            )
        except (TrafficStoreBusy, TrafficError, sqlite3.Error, OSError, ValueError) as exc:
            dispatch = "unknown" if reservation.wire_started else "not_sent"
            if record["execution"]["upstream_dispatched"]:
                dispatch = "sent"
            self._storage_failure(exc, transaction_id, dispatch)
            return

        stack.close()
        if session is not None and session_user is not None:
            state.record_session_transaction(
                session_user, transaction_id, method, normalized_target_url, upstream_status,
            )
        # The durable row is redacted. Fingerprint raw values while they still
        # exist in this handler; a missing callback keeps inventory fail-closed.
        if state.secret_capture_observer is not None:
            with suppress(Exception):
                state.secret_capture_observer(
                    effective_run_id, effective_worker_run_id, record,
                )

        # The durable traffic record is redacted. An explicitly configured,
        # run-local handoff may inspect a successful request before the raw
        # headers leave this handler; it must never alter proxy forwarding.
        if upstream_succeeded and upstream_status == 200 and state.cookie_handoff:
            response_record = record["response"]
            response_headers = response_record["headers"]
            media_type = next(
                (
                    str(header["value"]).split(";", 1)[0].strip().lower()
                    for header in response_headers
                    if str(header["name"]).lower() == "content-type"
                ),
                "",
            )
            with suppress(Exception):
                state.cookie_handoff(
                    ProxyCookieObservation(
                        run_id=effective_run_id,
                        method=method,
                        url=normalized_target_url,
                        status=upstream_status,
                        cookie_headers=tuple(
                            value for name, value in raw_headers if name.lower() == "cookie"
                        ),
                        media_type=media_type,
                        body_text=response_record["body"]["text"],
                        body_truncated=response_record["body"]["truncated"],
                    )
                )

        if not upstream_succeeded:
            self._send_json_error(upstream_status, record["execution"]["error"] or upstream_reason)
            return

        if unsafe_encoded_response:
            # The original partial response remains durable and makes the
            # run-wide secret index incomplete. The client receives a small
            # unencoded error instead of unverified compressed bytes.
            self._send_json_error(502, "upstream encoded response could not be verified")
            return

        self.send_response_only(upstream_status, upstream_reason)
        for name, value in relay_headers:
            self.send_header(name, value)
        no_body_status = upstream_status in {204, 205, 304} or 100 <= upstream_status < 200
        if method == "HEAD":
            if upstream_content_length is not None and not no_body_status:
                self.send_header("Content-Length", upstream_content_length)
        elif not no_body_status:
            self.send_header("Content-Length", str(len(upstream_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if method != "HEAD" and not no_body_status and upstream_body:
            self.wfile.write(upstream_body)

    def _read_exact(self, length: int) -> bytes:
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 16_384))
            if not chunk:
                raise ValueError("unexpected EOF reading request body")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    @staticmethod
    def _read_capped_response(response: http.client.HTTPResponse, limit: int) -> tuple[bytes, bool]:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(min(16_384, limit - total + 1))
            if not chunk:
                return b"".join(chunks), False
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                return b"".join(chunks)[:limit], True


class HttpForwardProxy:
    """Thread-safe, policy-enforced, bounded HTTP/1.1 forward proxy capturing into TrafficStore."""

    def __init__(
        self,
        store: TrafficStore,
        *,
        allowed_hosts: Sequence[str] | None = None,
        policy: PolicyConfig | None = None,
        scope: ScopeSpec | None = None,
        guard: PolicyGuard | None = None,
        run_id: str = "",
        intent_id: str = "",
        worker_run_id: str = "",
        config: ProxyConfig | None = None,
        cookie_handoff: CookieHandoff | None = None,
        secret_capture_observer: SecretCaptureObserver | None = None,
        network_budget: _NetworkRequestBudget | None = None,
        bola_post_gate: BolaPostGate | None = None,
        bola_read_gate: BolaReadGate | None = None,
    ) -> None:
        if not isinstance(store, TrafficStore):
            raise TypeError("store must be a TrafficStore")
        if (
            not isinstance(run_id, str)
            or not isinstance(intent_id, str)
            or not isinstance(worker_run_id, str)
        ):
            raise ProxyConfigError("run_id, intent_id, and worker_run_id must be strings")

        cfg = config if config is not None else ProxyConfig()
        if not cfg.allow_non_loopback and not _is_loopback_host(cfg.bind_host):
            raise ProxyConfigError(
                f"refusing non-loopback bind_host {cfg.bind_host!r} unless allow_non_loopback=True"
            )

        resolved_hosts = _resolve_allowed_hosts(
            allowed_hosts=allowed_hosts, policy=policy, scope=scope
        )
        has_host_allowlist = (
            allowed_hosts is not None or policy is not None or scope is not None or guard is None
        )

        self._store = store
        self._config = cfg
        self._allowed_hosts = resolved_hosts
        self._state = _ProxyState(
            store=store,
            config=cfg,
            allowed_hosts=resolved_hosts,
            has_host_allowlist=has_host_allowlist,
            guard=guard,
            pinned_run_id=run_id,
            default_intent_id=intent_id,
            default_worker_run_id=worker_run_id,
            cookie_handoff=cookie_handoff,
            secret_capture_observer=secret_capture_observer,
            network_budget=network_budget,
            bola_post_gate=bola_post_gate,
            bola_read_gate=bola_read_gate,
        )
        self._lifecycle_lock = Lock()
        self._close_result: Future[None] | None = None
        self._server: _ProxyHTTPServer | None = None
        self._thread: Thread | None = None
        self._started = False
        self._closed = False

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        return self._allowed_hosts

    @property
    def config(self) -> ProxyConfig:
        return self._config

    @property
    def is_running(self) -> bool:
        with self._lifecycle_lock:
            return self._started and not self._closed

    @property
    def address(self) -> tuple[str, int]:
        with self._lifecycle_lock:
            if self._server is None:
                raise RuntimeError("HttpForwardProxy has not been started")
            host, port = self._server.server_address[:2]
            return str(host), int(port)

    @property
    def host(self) -> str:
        return self.address[0]

    @property
    def port(self) -> int:
        return self.address[1]

    @property
    def proxy_url(self) -> str:
        host, port = self.address
        formatted = f"[{host}]" if ":" in host else host
        return f"http://{formatted}:{port}"

    @property
    def ca_file(self) -> str:
        return self._state.tls.ca_file

    def client_ssl_context(self) -> ssl.SSLContext:
        return self._state.tls.client_context()

    def register_binding_ticket(
        self, worker_run_id: str, transaction_id: str, method: str,
        url: str, request_sha256: str, parent_run_id: str, intent_id: str,
    ) -> str:
        return self._state.register_binding_ticket(
            worker_run_id, transaction_id, method, url, request_sha256,
            parent_run_id, intent_id,
        )

    def revoke_binding_ticket(self, ticket: str) -> None:
        self._state.revoke_binding_ticket(ticket)

    def register_session(
        self, *, worker_run_id: str, parent_run_id: str, intent_id: str = "",
        label: str = "session", parent_call_id: str = "", ttl_s: float = 120.0,
    ) -> tuple[str, str]:
        """Issue a revocable Basic proxy credential that attributes captures to one worker.

        Returns (user, password); pass them as `http://user:password@host:port`. Captures
        made with it are stored under `worker_run_id` with `<parent_call_id>.http.<seq>`
        (when `parent_call_id` is set, matching judge-selection-8) or `<label>-<uuid>`
        and `execution.session_binding=<label>`; they never count as a verified sender.
        """
        return self._state.register_session(
            ProxySessionBinding(
                worker_run_id, parent_run_id, intent_id, label, parent_call_id,
            ),
            ttl_s,
        )

    def close_session(self, user: str) -> tuple[tuple[str, str, str, int], ...]:
        """Revoke a session credential and return its recorded `(tx_id, method, url, status)`s."""
        return self._state.close_session(user)

    def revoke_session(self, user: str) -> None:
        self._state.revoke_session(user)

    def start(self) -> HttpForwardProxy:
        """Bind the listening socket and start the proxy server thread."""
        with self._lifecycle_lock:
            if self._closed:
                raise RuntimeError("HttpForwardProxy is already closed")
            if self._started:
                return self
            server = _ProxyHTTPServer((self._config.bind_host, self._config.bind_port), self._state)
            thread = Thread(target=server.serve_forever, daemon=True, name="base-harness-proxy")
            thread.start()
            self._server = server
            self._thread = thread
            self._started = True
            return self

    def close(self) -> None:
        """Stop listening and settle active handler threads before returning (idempotent)."""
        with self._lifecycle_lock:
            pending = self._close_result
            if pending is None:
                completion = self._close_result = Future()
                self._closed = True
                self._state.begin_closing()
                server, thread = self._server, self._thread
        if pending is not None:
            return pending.result()
        try:
            if server is not None:
                server.shutdown()
                server.server_close()
            if thread is not None:
                thread.join()
            with self._lifecycle_lock:
                self._server = self._thread = None
            self._settle_active_handlers()
            self._state.tls.close()
        except BaseException as exc:
            # Concurrent callers observe the same failure. A later close can
            # finish draining the tracked handlers without reopening admission.
            completion.set_exception(exc)
            with self._lifecycle_lock:
                self._close_result = None
            raise
        completion.set_result(None)

    def _settle_active_handlers(self) -> None:
        deadline = time.monotonic() + _HANDLER_CLOSE_TIMEOUT
        threads, sockets = self._state.snapshot_active()
        for sock in sockets:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        for handler in threads:
            handler.join(timeout=max(0.0, deadline - time.monotonic()))
        if any(self._state.snapshot_active()):
            raise TimeoutError("proxy handlers still active; keep the store open and retry close")

    def stop(self) -> None:
        """Alias for `close()`."""
        self.close()

    @contextmanager
    def bind_context(
        self, *, run_id: str, intent_id: str = "", worker_run_id: str = ""
    ) -> Iterator[None]:
        """Temporarily bind default correlation metadata for sequential proxy requests."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a nonempty string")
        prev = self._state.set_correlation_defaults(
            run_id=run_id, intent_id=intent_id, worker_run_id=worker_run_id
        )
        try:
            yield
        finally:
            self._state.set_correlation_defaults(
                run_id=prev[0], intent_id=prev[1], worker_run_id=prev[2]
            )

    def __enter__(self) -> HttpForwardProxy:
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.close()
