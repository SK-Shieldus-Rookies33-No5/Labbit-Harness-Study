"""HTTP body framing must complete before any jobs service mutation."""

import json
import socket
import threading
from http.client import HTTPResponse
from unittest.mock import Mock

import pytest

from base_harness import ui_http
from base_harness.ui_jobs import UiJobServer, UiJobService


def _send(server, path, length, body, *, eof=True, extra=""):
    with socket.create_connection(("127.0.0.1", server.port), timeout=3) as sock:
        sock.sendall(
            (
                f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {length}\r\n"
                f"{extra}\r\n"
            ).encode("latin1") + body
        )
        if eof:
            sock.shutdown(socket.SHUT_WR)
        with HTTPResponse(sock) as response:
            response.begin()
            assert response.getheader("Connection") == "close"
            return response.status, json.loads(response.read())


def test_incomplete_or_ambiguous_start_never_reserves(tmp_path, monkeypatch):
    monkeypatch.setattr(ui_http, "_BODY_TIMEOUT_S", 0.2, raising=False)
    service = UiJobService(experiments_dir=tmp_path / "jobs", out_dir=tmp_path / "runs")
    spy = Mock(wraps=service.start_job)
    monkeypatch.setattr(service, "start_job", spy)
    data = b'{"start_request_id":"request-1234"}'
    size = len(data)
    try:
        with UiJobServer(service, port=0) as server:
            for length, extra, eof, status in (
                (size + 1, "", True, 400),
                (size + 1, "", False, 408),
                (size, f"Content-Length: {size}\r\n", True, 400),
                (size, "Transfer-Encoding: chunked\r\n", True, 400),
                ("²", "", True, 400),
            ):
                actual, payload = _send(
                    server, "/jobs/fixture/start", length, data, eof=eof, extra=extra
                )
                assert actual == status and "error" in payload
            spy.assert_not_called()
            assert not service._store.get_start("local", "request-1234")
            assert not service.audit_rows() and not (tmp_path / "jobs").exists()
    finally:
        service.close()


def test_shutdown_rejects_request_still_reading_its_body(monkeypatch):
    entered = threading.Event()
    read = ui_http._UiJobHandler._read_json_body

    def reading(handler, **kwargs):
        entered.set()
        return read(handler, **kwargs)

    monkeypatch.setattr(ui_http._UiJobHandler, "_read_json_body", reading)
    service = Mock(spec=UiJobService)
    with UiJobServer(service, port=0) as server, (
        socket.create_connection(("127.0.0.1", server.port), timeout=3)
    ) as sock:
        sock.sendall(
            (
                f"POST /jobs HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n"
                "Content-Type: application/json\r\nContent-Length: 2\r\n\r\n"
            ).encode()
        )
        assert entered.wait(2)
        server.close()
        sock.sendall(b"{}")
        with HTTPResponse(sock) as response:
            response.begin()
            assert response.status == 503
        service.create_job.assert_not_called()


@pytest.mark.parametrize(("path", "limit", "operation", "status"), [
    ("/jobs", 512 * 1024, "create_job", 201),
    ("/providers", 65536, "create_provider", 201),
    ("/provider-models", 4096, "probe_provider_models", 200),
    ("/provider-models/approve", 4096, "approve_provider_probe", 200),
    ("/jobs/j/start", 2 * 1024 * 1024, "start_job", 201),
    ("/runs/r/documents/d01/analyze", 1024, "analyze_document", 200),
])
def test_body_limits_before_dispatch(path, limit, operation, status):
    service = Mock(spec=UiJobService)
    method = getattr(service, operation)
    method.return_value = (201, {}) if operation == "start_job" else {}
    body = b'{"start_request_id":"request-1234"}' if operation == "start_job" else b"{}"
    with UiJobServer(service, port=0) as server:
        assert _send(server, path, limit + 1, b"")[0] == 413
        assert _send(server, path, limit, body)[0] == 400
        method.assert_not_called()
        assert _send(server, path, limit, body.ljust(limit))[0] == status
        method.assert_called_once()
