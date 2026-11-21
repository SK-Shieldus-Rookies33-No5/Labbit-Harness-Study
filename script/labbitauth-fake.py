"""Local LabbitSign installation check for UI development only."""

import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"
PORT = 18443
ALLOWED_ORIGINS = {
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:8080",
    "http://localhost:8080",
}
extra_origin = os.environ.get("LABBIT_STATUS_ORIGIN")
if extra_origin:
    parsed = urlsplit(extra_origin)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("LABBIT_STATUS_ORIGIN must be an http(s) origin")
    ALLOWED_ORIGINS.add(f"{parsed.scheme}://{parsed.netloc}")


class StatusHandler(BaseHTTPRequestHandler):
    def _send(self, status, body=b"", content_type=None):
        origin = self.headers.get("Origin")
        self.send_response(status)
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Vary", "Origin")
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _origin_allowed(self):
        origin = self.headers.get("Origin")
        if origin and origin not in ALLOWED_ORIGINS:
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        return True

    def do_OPTIONS(self):
        if self._origin_allowed():
            self._send(204)

    def do_GET(self):
        if not self._origin_allowed():
            return
        url = urlsplit(self.path)
        if url.path != "/status":
            self._send(404)
            return
        nonce = parse_qs(url.query).get("nonce", [None])[0]
        if not nonce or not re.fullmatch(r"[a-f0-9]{32}", nonce):
            self._send(400)
            return
        body = json.dumps({
            "service": "LabbitSign", "protocol": 1, "running": True,
            "nonce": nonce, "version": "0.4.1",
        }).encode("utf-8")
        self._send(200, body, "application/json; charset=utf-8")

    def do_POST(self):
        if self._origin_allowed():
            self._send(404)


if __name__ == "__main__":
    try:
        with HTTPServer((HOST, PORT), StatusHandler) as server:
            print(f"LabbitSign status mock listening on http://{HOST}:{PORT}", flush=True)
            print(
                "Installation status only; certificate issuance and authentication "
                "are unavailable.",
                flush=True,
            )
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except OSError as error:
        raise SystemExit(f"LabbitSign status mock failed: {error}") from error
