"""Public, write-only HTTP endpoint for managed XSS probe fires.

Run behind a trusted HTTPS reverse proxy for non-local targets. This service
intentionally exposes no probe, fire or artifact read API.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sqlite3
import threading
import time
from collections.abc import Mapping
from contextlib import suppress
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .probe import _public_base_url, build_probe_script
from .store import XssFireError, XssFireStore, default_db_path

_PROBE_PATH = re.compile(r"/probe/(__xss_fire_[0-9a-f]{32})\.js\Z")
_FIRE_PATH = re.compile(r"/fire/(__xss_fire_[0-9a-f]{32})(/evidence)?\Z")
_METADATA_MAX = 16_384
_EVIDENCE_MAX = 8_388_608


def _loopback(host: str) -> bool:
    if host.lower() in {"localhost", "localhost."}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _CollectorHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        store: XssFireStore,
        public_base_url: str | None,
        artifact_retention_days: int,
        trusted_proxy_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
    ) -> None:
        super().__init__(address, _Handler)
        self.store = store
        self.public_base_url = public_base_url
        self._slots = threading.BoundedSemaphore(32)
        self._artifact_retention_days = artifact_retention_days
        self.trusted_proxy_networks = trusted_proxy_networks
        self._prune_lock = threading.Lock()
        self._last_prune: float | None = None
        try:
            self.maybe_prune()
        except Exception:
            self.server_close()
            raise

    def maybe_prune(self) -> None:
        now = time.monotonic()
        if (
            self._last_prune is not None and now - self._last_prune < 86_400
        ) or not self._prune_lock.acquire(blocking=False):
            return
        try:
            self.store.purge_artifacts(retention_days=self._artifact_retention_days)
            self.store.delete_expired(older_than_days=90)
            self._last_prune = now
        finally:
            self._prune_lock.release()

    def client_ip(self, peer: str, forwarded: str | None) -> str:
        try:
            peer_ip = ipaddress.ip_address(peer)
        except ValueError:
            return peer
        if not forwarded or not any(peer_ip in net for net in self.trusted_proxy_networks):
            return peer
        parts = [part.strip() for part in forwarded.split(",")]
        if not 1 <= len(parts) <= 8:
            return peer
        try:
            chain = [ipaddress.ip_address(part) for part in parts]
        except ValueError:
            return peer
        for address in reversed(chain):
            if not any(address in net for net in self.trusted_proxy_networks):
                return str(address)
        return peer

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _Handler(BaseHTTPRequestHandler):
    server: _CollectorHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Probe IDs are bearer-like callback capabilities. Avoid access logs.
        return

    def _reply(
        self,
        status: HTTPStatus | int,
        body: bytes = b"",
        *,
        content_type: str = "application/json; charset=utf-8",
        cors: bool = False,
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        if cors:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.close_connection = True
        if body:
            self.wfile.write(body)

    def _json(self, status: HTTPStatus | int, data: Mapping[str, Any], *, cors: bool) -> None:
        encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._reply(status, encoded, cors=cors)

    def _error(self, error: XssFireError, *, cors: bool = True) -> None:
        self._json(error.status, {"error": {"code": error.code, "message": str(error)}}, cors=cors)

    def _read_json(self, limit: int) -> dict[str, Any]:
        if self.headers.get("Transfer-Encoding") is not None:
            raise XssFireError("invalid_body", "chunked body is not accepted")
        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if ctype not in {"text/plain", "application/json"}:
            raise XssFireError("unsupported_media_type", "JSON text body required", 415)
        raw_length = self.headers.get("Content-Length")
        if raw_length is None or not raw_length.isascii() or not raw_length.isdecimal():
            raise XssFireError("invalid_body", "Content-Length is required", 411)
        if len(raw_length) > 8:
            raise XssFireError("body_too_large", "body exceeds collector limit", 413)
        length = int(raw_length)
        if length < 2 or length > limit:
            raise XssFireError("body_too_large", "body exceeds collector limit", 413)
        self.connection.settimeout(10)
        data = self.rfile.read(length)
        if len(data) != length:
            raise XssFireError("invalid_body", "incomplete request body")
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise XssFireError("invalid_body", "malformed JSON body") from exc
        if not isinstance(document, dict):
            raise XssFireError("invalid_body", "JSON object required")
        return document

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            return self._json(HTTPStatus.OK, {"status": "ok"}, cors=False)
        match = _PROBE_PATH.fullmatch(self.path)
        if match is None:
            return self._error(XssFireError("not_found", "route not found", 404), cors=False)
        probe_id = match.group(1)
        probe = self.server.store.get_probe(probe_id)
        if probe is None:
            return self._error(XssFireError("probe_not_found", "probe not found", 404), cors=False)
        if datetime.fromisoformat(probe["expires_at"]) <= datetime.now(UTC):
            return self._error(XssFireError("probe_expired", "probe has expired", 410), cors=False)
        try:
            assert self.server.public_base_url is not None
            script = build_probe_script(probe_id, self.server.public_base_url)
        except (OSError, XssFireError):
            return self._error(
                XssFireError("probe_unavailable", "probe script unavailable", 503), cors=False
            )
        self._reply(
            HTTPStatus.OK, script,
            content_type="application/javascript; charset=utf-8", cors=False,
        )

    def do_OPTIONS(self) -> None:  # noqa: N802
        if _FIRE_PATH.fullmatch(self.path) is None:
            return self._error(XssFireError("not_found", "route not found", 404))
        self._reply(HTTPStatus.NO_CONTENT, cors=True)

    def do_POST(self) -> None:  # noqa: N802
        match = _FIRE_PATH.fullmatch(self.path)
        if match is None:
            return self._error(XssFireError("not_found", "route not found", 404))
        probe_id, suffix = match.groups()
        try:
            self.server.maybe_prune()
            document = self._read_json(_EVIDENCE_MAX if suffix else _METADATA_MAX)
            if suffix:
                fire = self.server.store.record_evidence(probe_id, document)
                self._json(HTTPStatus.ACCEPTED, {"fire_id": fire["fire_id"]}, cors=True)
            else:
                fire, duplicate = self.server.store.record_fire(
                    probe_id, document,
                    remote_ip=self.server.client_ip(
                        self.client_address[0], self.headers.get("X-Forwarded-For")
                    ),
                )
                self._json(
                    HTTPStatus.ACCEPTED,
                    {"fire_id": fire["fire_id"], "duplicate": duplicate},
                    cors=True,
                )
        except XssFireError as exc:
            self._error(exc)
        except (sqlite3.Error, OSError):
            self._error(XssFireError("collector_unavailable", "collector unavailable", 503))


class XssFireCollector:
    """Start/stop wrapper for tests and local collector operation."""

    def __init__(
        self,
        store: XssFireStore,
        *,
        host: str = "127.0.0.1",
        port: int = 8787,
        public_base_url: str | None = None,
        allow_non_loopback: bool = False,
        artifact_retention_days: int = 30,
        trusted_proxies: tuple[str, ...] = (),
    ) -> None:
        if not isinstance(host, str) or not host or any(char.isspace() for char in host):
            raise XssFireError("invalid_host", "invalid collector bind host")
        if type(port) is not int or not 0 <= port <= 65535:
            raise XssFireError("invalid_port", "invalid collector port")
        if not allow_non_loopback and not _loopback(host):
            raise XssFireError("non_loopback_rejected", "non-loopback bind requires opt-in")
        if (
            type(artifact_retention_days) is not int
            or not 0 <= artifact_retention_days <= 365
        ):
            raise XssFireError("invalid_retention", "invalid artifact retention days")
        try:
            networks = tuple(ipaddress.ip_network(item, strict=False) for item in trusted_proxies)
        except ValueError as exc:
            raise XssFireError("invalid_trusted_proxy", "invalid trusted proxy CIDR") from exc
        self._server = _CollectorHTTPServer(
            (host, port), store, None, artifact_retention_days, networks
        )
        actual_port = self._server.server_address[1]
        if public_base_url is None:
            if not _loopback(host):
                self._server.server_close()
                raise XssFireError(
                    "public_base_url_required", "public collector URL is required"
                )
            authority = f"[{host}]" if ":" in host else host
            public_base_url = f"http://{authority}:{actual_port}"
        try:
            self._server.public_base_url = _public_base_url(public_base_url)
        except Exception:
            self._server.server_close()
            raise
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        return self._server.server_address[:2]

    @property
    def public_base_url(self) -> str:
        assert self._server.public_base_url is not None
        return self._server.public_base_url

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("collector already started")
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join(timeout=5)
            self._thread = None
        self._server.server_close()

    def __enter__(self) -> XssFireCollector:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def serve_forever(self) -> None:
        try:
            self._server.serve_forever()
        finally:
            self._server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the public XSS fire collector")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--db", type=Path, default=None)
    parser.add_argument("--public-base-url", default=None)
    parser.add_argument("--allow-non-loopback", action="store_true")
    parser.add_argument("--prune-artifacts", action="store_true")
    parser.add_argument("--retention-days", type=int, default=30)
    parser.add_argument("--trusted-proxy", action="append", default=[], metavar="CIDR")
    args = parser.parse_args(argv)
    store = XssFireStore(args.db if args.db is not None else default_db_path())
    if args.prune_artifacts:
        count = store.purge_artifacts(retention_days=args.retention_days)
        print(f"Purged {count} XSS fire artifacts")
        return 0
    collector = XssFireCollector(
        store, host=args.host, port=args.port,
        public_base_url=args.public_base_url,
        allow_non_loopback=args.allow_non_loopback,
        artifact_retention_days=args.retention_days,
        trusted_proxies=tuple(args.trusted_proxy),
    )
    print(f"XSS fire collector listening on {collector.address[0]}:{collector.address[1]}")
    with suppress(KeyboardInterrupt):
        collector.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
