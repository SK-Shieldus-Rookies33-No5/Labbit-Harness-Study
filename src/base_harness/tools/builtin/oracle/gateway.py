"""Host-owned loopback reverse gateway between the oracle child process and the target.

The child is told this address and nothing else. Each request it sends is checked against the
baseline, rebuilt by the host (real origin, recorded query or body, allowlisted headers) and sent
through the caller's `send`, the recorded sending path of the HTTP tools.

The child always sends a bodiless GET with the target parameter in the query, whatever the
baseline is. For a recorded POST (`json_body`, `form_body`) the host takes that one value and
writes it into the recorded body in place of the target field; the method, the other fields
and the Content-Type are the recorded ones, and the child sees none of them.

Nothing the child puts in a header reaches the target, and no response header but the content
type and the redirect location reaches the child.

The loopback port is reachable by every process of the host while a call runs. Each gateway
therefore serves only below a random 128-bit path prefix that the child alone is told (it is
part of `base_url`); a request without it is refused before anything is sent.
"""

from __future__ import annotations

import hmac
import http.server
import secrets
import threading
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .baseline import BaselineRequest
from .verdict import GatewayCounters

__all__ = ["GatewayCounters", "OracleGateway", "ROLE_ORACLE_REQUEST", "child_transaction_id"]

Record = dict[str, Any]
# (transaction ID, URL, headers, role, body or None) -> the stored record
Send = Callable[[str, str, Mapping[str, str], str, "str | None"], Record]

ROLE_ORACLE_REQUEST = "oracle_request"
_BODILESS = frozenset({204, 304})
_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT")
_CHILD_METHOD = "GET"  # what the child speaks; the upstream method is the baseline's


def child_transaction_id(call_id: str, n: int) -> str:
    """Transaction ID of the n-th admitted child request (arrival order, from 1)."""
    return f"{call_id}.http.{n:04d}"


class _Refused(Exception):
    def __init__(self, status: int, reason: str = "") -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


class _Server(http.server.ThreadingHTTPServer):
    # Handler threads are joined by server_close(), so none outlives the gateway.
    daemon_threads = False
    block_on_close = True
    gateway: OracleGateway


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "oracle-gateway"
    sys_version = ""
    timeout = 8  # an idle child connection never holds a handler thread for longer
    server: _Server

    def _serve(self) -> None:
        self.close_connection = True
        status, headers, body = self.server.gateway.handle(self.command, self.path, self.headers)
        try:
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            return  # the child went away; the exchange with the target is already recorded

    def log_message(self, *_: Any) -> None:
        return


for _method in _METHODS:
    setattr(_Handler, f"do_{_method}", _Handler._serve)


class OracleGateway:
    """Admits only variations of the baseline in its target parameter, one at a time."""

    def __init__(
        self,
        baseline: BaselineRequest,
        *,
        call_id: str,
        target_param: str,
        max_requests: int,
        send: Send,
        child_body: Callable[[str], str],
    ) -> None:
        if baseline.value_of(target_param) is None:
            raise ValueError("target_param must occur exactly once in the baseline")
        self._baseline = baseline
        self._call_id = call_id
        self._param = target_param
        self._max = max_requests
        self._send = send
        self._child_body = child_body
        # Query parameters the child may repeat with their baseline value. It is never told
        # the fields of a recorded body, so for those it may send the target parameter only.
        self._others = tuple(
            pair for pair in baseline.query if pair[0] != target_param
        ) if baseline.location == "query" else ()
        self._lock = threading.Lock()
        self._admitted = 0
        self._denied = 0
        self._budget_exceeded = False
        self._scope_violation = ""
        self._upstream_errors = 0
        self._prefix = f"/{secrets.token_hex(16)}"  # 128 bits, new for every call
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.gateway = self
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05},
            name="oracle-gateway", daemon=True,
        )
        self._started = False

    def __enter__(self) -> OracleGateway:
        self._thread.start()
        self._started = True
        return self

    def __exit__(self, *exc: object) -> None:
        if self._started:
            self._server.shutdown()
        self._server.server_close()
        if self._started:
            self._thread.join(timeout=2)

    @property
    def base_url(self) -> str:
        """The address the child is given: loopback port and this call's secret path prefix."""
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}{self._prefix}"

    def counters(self) -> GatewayCounters:
        with self._lock:
            return GatewayCounters(
                admitted=self._admitted,
                denied=self._denied,
                budget_exceeded=self._budget_exceeded,
                scope_violation=self._scope_violation,
                upstream_errors=self._upstream_errors,
            )

    # ------------------------------------------------------------------ one request

    def handle(
        self, method: str, target: str, headers: Mapping[str, str]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        """Check, rebuild, send and record one child request. One request at a time: the auth
        context serves a single request, and arrival order is the transaction order."""
        with self._lock:
            try:
                value = self._admit(method, target, headers)
            except _Refused as refused:
                self._denied += 1
                if refused.status == 429:
                    self._budget_exceeded = True
                else:
                    self._scope_violation = self._scope_violation or refused.reason
                return refused.status, [], b""
            self._admitted += 1
            transaction_id = child_transaction_id(self._call_id, self._admitted)
            try:
                url, body = self._baseline.rebuilt(self._param, value)
                record = self._send(
                    transaction_id, url, dict(self._baseline.replay_headers),
                    ROLE_ORACLE_REQUEST, body,
                )
            except Exception:
                record = None
            response = record.get("response") if isinstance(record, Mapping) else None
            execution = record.get("execution") if isinstance(record, Mapping) else None
            if (
                not isinstance(response, Mapping)
                or not isinstance(execution, Mapping)
                or execution.get("error") is not None
            ):
                self._upstream_errors += 1
                return 502, [], b""
            return self._child_response(response)

    def _admit(self, method: str, target: str, headers: Mapping[str, str]) -> str:
        """The child's value of the target parameter, or the refusal. Nothing is sent here."""
        head, rest = target[: len(self._prefix)], target[len(self._prefix):]
        if not hmac.compare_digest(
            head.encode("utf-8", "surrogateescape"), self._prefix.encode("ascii")
        ) or not rest.startswith("/"):
            # Not this call's child (or a child asking outside the address it was given). The
            # reason holds nothing of the request: it may come from another local process.
            raise _Refused(403, "blocked gateway request without the call prefix")
        target = rest
        parts = urlsplit(target)
        if parts.scheme or parts.netloc:
            raise _Refused(403, "blocked absolute request target")
        if method != _CHILD_METHOD or parts.path != self._baseline.path:
            raise _Refused(403, f"blocked gateway request {method} {parts.path[:200]}")
        if headers.get("Transfer-Encoding") or headers.get("Content-Length", "0").strip() != "0":
            raise _Refused(403, "blocked gateway request with a body")
        try:
            pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=bool(parts.query))
        except ValueError:
            raise _Refused(403, "blocked gateway request with a malformed query") from None
        values = [value for name, value in pairs if name == self._param]
        if len(values) != 1:
            raise _Refused(403, "blocked gateway request without exactly one target parameter")
        if any(pair not in self._others for pair in pairs if pair[0] != self._param):
            raise _Refused(403, "blocked gateway request with a parameter the baseline lacks")
        if self._admitted >= self._max:
            raise _Refused(429)
        return values[0]

    def _child_response(
        self, response: Mapping[str, Any]
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        status = int(response.get("status") or 502)
        out: list[tuple[str, str]] = []
        for name in ("Content-Type", "Location"):
            found = next(
                (
                    str(item.get("value", ""))
                    for item in response.get("headers") or ()
                    if isinstance(item, Mapping)
                    and str(item.get("name", "")).lower() == name.lower()
                ),
                "",
            )
            if not found:
                continue
            if name == "Location":
                # The child knows the gateway, not the target: show it its own address.
                found = self._child_body(found).replace(self._baseline.origin, self.base_url)
            else:
                # The body below is the recorded text, sent as UTF-8.
                found = found.split(";")[0].strip() + "; charset=utf-8"
            if "\r" not in found and "\n" not in found:
                out.append((name, found))
        body = response.get("body")
        text = body.get("text", "") if isinstance(body, Mapping) else ""
        payload = b"" if status in _BODILESS or status < 200 else self._child_body(
            text if isinstance(text, str) else ""
        ).encode("utf-8")
        return status, out, payload
