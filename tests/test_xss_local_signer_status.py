"""The optional local signer read is exact, bounded, and noncredentialed."""

from __future__ import annotations

import json
import socketserver
import threading
from time import monotonic

import pytest

from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    _browser_block_reason,
)
from base_harness.tools.builtin.xss.local_signer_status import (
    _fetch_status,
    _validate_response,
)


ORIGIN = "https://bank.example.test"
NONCE = "1234567890abcdef"
STATUS = f"http://127.0.0.1:18443/status?nonce={NONCE}"


def _browser_request(*, enabled: bool) -> BrowserObservationRequest:
    return BrowserObservationRequest(
        display_url=ORIGIN + "/#/support/notices",
        probe_id="__xss_probe_123456789abc",
        observed_value="marker",
        policy=PolicyConfig(allowed_hosts=("bank.example.test",), allowed_url_paths=("/",)),
        local_signer_status=enabled,
        exact_display_or_queryless_get=True,
    )


@pytest.mark.parametrize(
    ("target", "method", "resource_type", "allowed"),
    [
        (STATUS, "GET", "fetch", True),
        (STATUS, "OPTIONS", "fetch", True),
        (STATUS, "POST", "fetch", False),
        (STATUS, "HEAD", "fetch", False),
        (STATUS, "GET", "script", False),
        (STATUS.replace("/status", "/issue"), "GET", "fetch", False),
        (STATUS.replace(":18443", ":18444"), "GET", "fetch", False),
        (STATUS.replace("127.0.0.1", "localhost"), "GET", "fetch", False),
        (STATUS.replace("nonce=", "other="), "GET", "fetch", False),
        (STATUS + "&other=x", "GET", "fetch", False),
        (STATUS + "#x", "GET", "fetch", False),
        (STATUS.replace(NONCE, "short"), "GET", "fetch", False),
        (STATUS.replace("http:", "https:"), "GET", "fetch", False),
    ],
)
def test_status_exception_is_exact_and_does_not_expand_http_scope(
    target: str, method: str, resource_type: str, allowed: bool,
) -> None:
    request = _browser_request(enabled=True)
    reason = _browser_block_reason(
        request, target, method, ("https", "bank.example.test", 443), resource_type
    )
    assert (reason is None) is allowed
    assert request.policy.url_scope_error("url", STATUS) is not None


def test_status_exception_is_disabled_by_default() -> None:
    request = _browser_request(enabled=False)
    assert _browser_block_reason(
        request, STATUS, "GET", ("https", "bank.example.test", 443), "fetch"
    ) == "other_origin"
    enabled = _browser_request(enabled=True)
    assert _browser_block_reason(
        enabled, STATUS, "GET", ("http", "bank.example.test", 80), "fetch"
    ) == "other_origin"


def _raw_response(nonce: str = NONCE, *, origin: str = ORIGIN,
                  extra: bool = False) -> bytes:
    payload = {
        "service": "LabbitSign", "version": "0.4.2", "protocol": 1,
        "running": True, "nonce": nonce,
    }
    if extra:
        payload["extra"] = "x"
    body = json.dumps(payload).encode()
    return (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        f"Access-Control-Allow-Origin: {origin}\r\nContent-Length: {len(body)}\r\n"
        "Connection: keep-alive\r\n\r\n".encode() + body
    )


def _options_response(*, allow_pna: bool) -> bytes:
    pna = "Access-Control-Allow-Private-Network: true\r\n" if allow_pna else ""
    return (
        "HTTP/1.1 204 No Content\r\n"
        f"Access-Control-Allow-Origin: {ORIGIN}\r\n"
        "Access-Control-Allow-Methods: GET,OPTIONS\r\n"
        f"{pna}Content-Length: 0\r\n\r\n"
    ).encode()


def test_upstream_validation_rejects_wrong_nonce_origin_or_extra_fields() -> None:
    status, headers, body = _validate_response(
        _raw_response(), "GET", NONCE, ORIGIN, pna_requested=False,
    )
    assert status == 200
    assert headers == {
        "access-control-allow-origin": ORIGIN,
        "content-type": "application/json",
    }
    assert json.loads(body)["nonce"] == NONCE
    for raw in (
        _raw_response("differentNonce123"),
        _raw_response(origin="https://other.test"),
        _raw_response(extra=True),
        _raw_response().replace(b"HTTP/1.1 200 OK", b"HTTP/1.1 302 Found"),
        _raw_response().replace(b"Connection: keep-alive", b"Set-Cookie: secret=x"),
    ):
        with pytest.raises(ValueError):
            _validate_response(raw, "GET", NONCE, ORIGIN, pna_requested=False)
    original_header, _, original_body = _raw_response().partition(b"\r\n\r\n")
    duplicate_body = original_body[:-1] + b', "nonce": "' + NONCE.encode() + b'"}'
    duplicate_header = original_header.replace(
        f"Content-Length: {len(original_body)}".encode(),
        f"Content-Length: {len(duplicate_body)}".encode(),
    )
    with pytest.raises(ValueError):
        _validate_response(
            duplicate_header + b"\r\n\r\n" + duplicate_body,
            "GET", NONCE, ORIGIN, pna_requested=False,
        )
    with pytest.raises(ValueError):
        _validate_response(
            _options_response(allow_pna=False), "OPTIONS", NONCE, ORIGIN,
            pna_requested=True,
        )
    status, headers, body = _validate_response(
        _options_response(allow_pna=True), "OPTIONS", NONCE, ORIGIN,
        pna_requested=True,
    )
    assert (status, body) == (204, b"")
    assert headers["access-control-allow-private-network"] == "true"


def test_fixed_upstream_get_rebuilds_headers_and_stops_at_content_length() -> None:
    observed: list[bytes] = []
    release_upstream = threading.Event()

    class FakeSigner(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            observed.append(self.request.recv(8192))
            self.request.sendall(_raw_response())
            release_upstream.wait(4)  # Success must not depend on EOF.

    class FakeServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    with FakeServer(("127.0.0.1", 0), FakeSigner) as upstream:
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        started = monotonic()
        status, headers, body = _fetch_status(
            NONCE, ORIGIN + ":443", upstream_host="127.0.0.1",
            upstream_port=upstream.server_address[1],
        )
        assert monotonic() - started < 3
        assert status == 200 and headers["access-control-allow-origin"] == ORIGIN
        assert json.loads(body)["nonce"] == NONCE
        assert len(observed) == 1
        assert observed[0].startswith(f"GET /status?nonce={NONCE} HTTP/1.1\r\n".encode())
        assert b"Host: 127.0.0.1:18443\r\n" in observed[0]
        assert f"Origin: {ORIGIN}\r\n".encode() in observed[0]
        assert not any(term in observed[0].lower() for term in (b"cookie:", b"authorization:"))
        release_upstream.set()
        upstream.shutdown()


@pytest.mark.parametrize("nonce,method", [("short", "GET"), (NONCE, "POST"), (NONCE, "HEAD")])
def test_invalid_requests_fail_before_socket_connect(nonce: str, method: str) -> None:
    with pytest.raises(ValueError):
        _fetch_status(
            nonce, ORIGIN, method=method, upstream_host="127.0.0.1", upstream_port=1,
        )


def test_http_1_0_local_signer_response_is_accepted() -> None:
    raw = _raw_response().replace(b"HTTP/1.1 200 OK", b"HTTP/1.0 200 OK", 1)
    status, headers, body = _validate_response(
        raw, "GET", NONCE, ORIGIN, pna_requested=False,
    )
    assert status == 200
    assert headers["access-control-allow-origin"] == ORIGIN
    assert json.loads(body)["nonce"] == NONCE


def test_fetch_local_signer_status_falls_back_to_loopback_only_on_dns_miss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    from base_harness.tools.builtin.xss import local_signer_status as mod

    seen: list[str] = []

    def fake_fetch(nonce, trusted_origin, *, method="GET", pna_requested=False,
                   upstream_host, upstream_port):
        seen.append(f"{upstream_host}:{upstream_port}")
        if upstream_host == "host.docker.internal":
            raise socket.gaierror(-2, "Name or service not known")
        return 200, {"access-control-allow-origin": ORIGIN}, b"{}"

    monkeypatch.setattr(mod, "_fetch_status", fake_fetch)
    status, _, _ = mod.fetch_local_signer_status(NONCE, ORIGIN)
    assert status == 200
    assert seen == ["host.docker.internal:18443", "127.0.0.1:18443"]

    seen.clear()

    def fake_refused(nonce, trusted_origin, *, method="GET", pna_requested=False,
                     upstream_host, upstream_port):
        seen.append(f"{upstream_host}:{upstream_port}")
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(mod, "_fetch_status", fake_refused)
    with pytest.raises(ConnectionRefusedError):
        mod.fetch_local_signer_status(NONCE, ORIGIN)
    assert seen == ["host.docker.internal:18443"]
