"""GET-only HTTP boundary for a local archive reader."""

import json
import re
import sys

from base_harness.engine import RunManager
from base_harness.types import RunLifecycleStatus

from .api import _RUN_ID_RE, LocalRunServer, ServerConfig, _RunHttpHandler

_RUN_PATH = re.compile(
    r"/runs/([^/]+)(?:/report/revisions(?:/(?:0|[1-9][0-9]{0,3})(?:/published/(?:json|markdown))?)?)?"
)
_STATUS_QUERIES = {f"status={status.value}" for status in RunLifecycleStatus}


def is_readable_run_id(run_id: str) -> bool:
    return _RUN_ID_RE.fullmatch(run_id) is not None and ".." not in run_id


class _ReadOnlyRunHandler(_RunHttpHandler):
    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        port = self.server.server_port
        host = "127.0.0.1" if port == 80 else f"127.0.0.1:{port}"
        if self.headers.get_all("Host") != [host]:
            return self._deny(403, "invalid_host", "loopback Host required")
        if self.command != "GET":
            return self._deny(405, "method_not_allowed", "GET required", headers={"Allow": "GET"})
        if (
            self.headers.get_all("Content-Length") not in (None, ["0"])
            or "Transfer-Encoding" in self.headers
            or "Expect" in self.headers
            or "Upgrade" in self.headers
        ):
            return self._deny(400, "invalid_request", "body or protocol change is not allowed")

        # BaseHTTPRequestHandler can normalize leading slashes in self.path.
        target = self.requestline.split()[1]
        path, separator, query = target.partition("?")
        match = _RUN_PATH.fullmatch(path)
        if path != "/runs" and (match is None or not is_readable_run_id(match[1])):
            return self._deny(404, "not_found", "endpoint not found")
        if separator and (path != "/runs" or query not in _STATUS_QUERIES):
            return self._deny(400, "invalid_query_param", "query is not allowed")
        return True

    def handle_expect_100(self) -> bool:
        return self._deny(400, "invalid_request", "request body is not allowed")

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _deny(self, status, code, message, *, headers=None) -> bool:
        self.close_connection = True
        print(
            json.dumps({"event": "read_request_denied", "code": code, "status": status}),
            file=sys.stderr,
        )
        self._send_error_json(status, code, message, headers=headers)
        return False


class LocalReadOnlyRunServer(LocalRunServer):
    """Loopback-only listener that owns its archive manager."""

    _handler_class = _ReadOnlyRunHandler

    def __init__(self, manager: RunManager, *, port: int):
        super().__init__(manager, ServerConfig(port=port, owns_manager=True))
