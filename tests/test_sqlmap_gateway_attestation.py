"""BUG-14 (postmortem 14f39847 2.3, P0-1a): sqlmap stopped early still has its traffic attested.

A scan killed for its request budget or its deadline writes no `traffic.har`. The bounded
gateway forwarded every request and read every response itself, so its own exchange log
attests the scan: the run secrets it carries are registered and run-wide secret coverage
stays complete. Every case where the gateway could not record or read an exchange whole is
paired with an accepted one and still marks the coverage incomplete.

Real gateway, real TransactionStore, a scripted scanner and a loopback target; no sqlmap.
"""

from __future__ import annotations

import gzip
import http.server
import json
import threading
import zlib
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from base_harness.tools.builtin.common.api_inventory import api_inventory_tool
from base_harness.tools.builtin.common.run_api_inventory import run_api_inventory_tool
from base_harness.tools.builtin.sqli import sqlmap as sqlmap_module
from base_harness.tools.builtin.sqli.sqlmap import (
    _gateway_decoded,
    _gateway_exchange,
    _GatewayState,
    sqlmap_scan_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

RUN, WORKER = "main", "sqli-worker"
COOKIE = "gw-session-cookie-7f3a9c2e51"
TOKEN = "gw-access-token-4b8d0e6a77"
BEARER = "gw-bearer-credential-19c5"
FRESH = "intent-fresh-0001"
COVERAGE_WITHHELD = "run-wide secret coverage is incomplete"


class _Target:
    """A loopback target answering every GET with a session cookie and a JSON access token.

    `coding` is the Content-Encoding of the body: "" (plain), "gzip", or "br" (a coding the
    gateway does not decode; the body is sent as is)."""

    def __init__(self, coding: str = "") -> None:
        body = json.dumps({"items": [1], "access_token": TOKEN}).encode()
        payload = gzip.compress(body) if coding == "gzip" else body
        self.requests = 0
        target = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                target.requests += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", f"session={COOKIE}; HttpOnly")
                if coding:
                    self.send_header("Content-Encoding", coding)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_):
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


_SCANNER = r'''
import http.client, sys, time
MODE = __MODE__
request = open(sys.argv[sys.argv.index("-r") + 1], newline="").read()
head = request.split("\r\n\r\n", 1)[0].split("\r\n")
target = head[0].split(" ")[1]
headers = dict(line.split(": ", 1) for line in head[1:])
host, port = headers.pop("Host").rsplit(":", 1)
traffic = open(sys.argv[sys.argv.index("-t") + 1], "w")
for index in range(2 if MODE == "timeout" else 20):
    connection = http.client.HTTPConnection(host, int(port), timeout=5)
    probe = target if index == 0 else target.replace("id=1", f"id=1%20AND%20{index}={index}")
    connection.request("GET", probe, body=b"\xff\xfe" if MODE == "binary" else None,
                       headers=headers)
    response = connection.getresponse()
    body = response.read()
    # sqlmap's -t log, written as it goes: it survives the kill and is a masked artifact.
    traffic.write(f"HTTP response [#{index + 1}] ({response.status}):\n"
                  f"Set-Cookie: {response.getheader('Set-Cookie', '')}\n\n"
                  + body.decode("utf-8", "replace") + "\n\n")
    traffic.flush()
    connection.close()
    time.sleep(0.05)
time.sleep(30)  # stopped before it writes its HAR or its report
'''


def _scanner(path: Path, mode: str) -> Path:
    script = path / f"gateway_scanner_{mode}.py"
    script.write_text(_SCANNER.replace("__MODE__", repr(mode)))
    return script


def _scan(tmp_path: Path, mode: str, *, coding: str = "", timeout_s: float = 600):
    target = _Target(coding)
    store = TransactionStore()
    store.bind_worker(WORKER, RUN, "sqli")
    try:
        tool = sqlmap_scan_tool(
            store, executable=_scanner(tmp_path, mode), artifact_root=tmp_path / "artifacts",
            timeout_s=timeout_s,
        )
        arguments = {
            "url": target.url + "/items?id=1", "method": "GET", "parameter": "id",
            "technique": "boolean", "max_requests": 3,
            "headers": {"Authorization": f"Bearer {BEARER}"},
        }
        output = tool.handler(arguments, ToolContext(WORKER, "scan", timeout_s=10))
    finally:
        target.close()
    directory = tmp_path / f"artifacts/{WORKER}/scan"
    manifest = json.loads((directory / "manifest.json").read_text())
    return store, output, manifest, directory, target


def _inventories(store: TransactionStore, origin: str) -> tuple[dict, dict]:
    run_wide = json.loads(run_api_inventory_tool(store).handler(
        {"origin": origin}, ToolContext(WORKER, "run-inventory")).content)
    local = json.loads(api_inventory_tool(store).handler(
        {"origin": origin}, ToolContext(WORKER, "inventory")).content)
    return run_wide, local


@pytest.mark.parametrize("coding", ["", "gzip"])
def test_budget_stopped_scan_without_har_is_attested_by_the_gateway_log(tmp_path, coding):
    store, output, manifest, directory, target = _scan(tmp_path, "budget", coding=coding)
    # The fixture reached the failure it names: a budget stop that left no HAR and no report.
    finding = output.findings[0]
    assert finding.reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert (manifest["budget_exceeded"], manifest["timed_out"]) == (True, False)
    assert manifest["request_count"] == target.requests == 3
    assert not (directory / "traffic.har").exists()
    assert not (directory / "report.json").exists()
    # The gateway log attested every forwarded request: no gap, run-wide coverage complete.
    assert manifest["secret_attestation"] == "gateway_log"
    assert store.run_secret_coverage_gaps(RUN) == {}
    assert store.run_secret_index_state(WORKER) == (True, 0)
    # Its secrets were registered (a gzip body read as the scanner reads it), so detection is
    # not weakened: each is caught, and only an unrelated value is certified free.
    for secret in (COOKIE, TOKEN, BEARER):
        assert store.run_text_contains_secret(RUN, f"intent-{secret}-x") is True
    assert store.run_text_contains_secret(RUN, FRESH) is False
    # The scanner's own traffic log survived the kill and is masked like every artifact,
    # including the response body token only the gateway's log names (no HAR is left).
    traffic = (directory / "traffic.txt").read_text()
    assert "Set-Cookie: session=" in traffic and COOKIE not in traffic
    if not coding:
        assert '"access_token": "[masked]"' in traffic and TOKEN not in traffic
    # Later inventories are not withheld for this scan.
    run_wide, local = _inventories(store, target.url)
    assert "withheld_reason" not in run_wide
    assert COVERAGE_WITHHELD not in json.dumps(run_wide["issues"])
    assert COVERAGE_WITHHELD not in json.dumps(local["issues"])


def test_timed_out_scan_without_har_is_attested_by_the_gateway_log(tmp_path):
    store, _output, manifest, directory, target = _scan(tmp_path, "timeout", timeout_s=2)
    assert (manifest["timed_out"], manifest["budget_exceeded"]) == (True, False)
    assert manifest["request_count"] == target.requests == 2
    assert not (directory / "traffic.har").exists()
    assert manifest["secret_attestation"] == "gateway_log"
    assert store.run_secret_coverage_gaps(RUN) == {}
    assert store.run_text_contains_secret(RUN, COOKIE) is True
    assert store.run_text_contains_secret(RUN, FRESH) is False


@pytest.mark.parametrize(
    ("mode", "coding", "log_limit"),
    [
        ("binary", "", None),   # a request body that is not UTF-8: its secrets are unreadable
        ("budget", "br", None),  # a response coding the gateway cannot undo
        ("budget", "", 64),     # the log ran out of room: an exchange went unrecorded
    ],
)
def test_gateway_log_that_cannot_attest_keeps_the_coverage_gap(
    tmp_path, monkeypatch, mode, coding, log_limit
):
    if log_limit is not None:
        monkeypatch.setattr(sqlmap_module, "_GATEWAY_LOG_MAX_BYTES", log_limit)
    store, output, manifest, directory, target = _scan(tmp_path, mode, coding=coding)
    # The same budget stop and missing HAR as the accepted case above.
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert manifest["request_count"] == target.requests == 3
    assert not (directory / "traffic.har").exists()
    assert "secret_attestation" not in manifest
    # Fail closed: one producer_unattested gap, no certified absence, inventories withheld.
    assert store.run_secret_coverage_gaps(RUN) == {"producer_unattested": 1}
    assert store.run_secret_index_state(WORKER)[0] is False
    assert store.run_text_contains_secret(RUN, FRESH) is None
    assert COOKIE not in (directory / "traffic.txt").read_text()
    run_wide, local = _inventories(store, target.url)
    assert run_wide["withheld_reason"] == "secret_coverage_incomplete"
    assert COVERAGE_WITHHELD in json.dumps(local["issues"])


def _state() -> _GatewayState:
    return _GatewayState(urlsplit("http://127.0.0.1:9/items?id=1"), "GET", 5, "")


def test_sealed_gateway_admits_nothing_and_waits_for_every_admitted_exchange():
    state = _state()
    assert state.admit("GET", "/items?id=1")
    # Still in flight when the wait ends: the log cannot attest.
    assert state.seal(0.05) == ({"log": {"entries": []}}, False)
    assert not state.admit("GET", "/items?id=2")
    assert (state.request_count, state.budget_exceeded, state.scope_violation) == (1, False, "")
    entry, size = _gateway_exchange("GET", "http://127.0.0.1:9/items?id=1", [], b"", 200, "OK",
                                    [], b"ok")
    state.settle(entry, size)
    assert state.seal(0.05) == ({"log": {"entries": [entry]}}, True)


def test_unrecorded_exchange_never_attests():
    state = _state()
    assert state.admit("GET", "/items?id=1") and state.admit("GET", "/items?id=2")
    entry, size = _gateway_exchange("GET", "http://127.0.0.1:9/items?id=1", [], b"", 200, "OK",
                                    [], b"ok")
    state.settle(entry, size)
    state.settle(None, 0)  # refused before its body was read whole
    assert state.seal(0.05) == ({"log": {"entries": [entry]}}, False)


def test_upstream_failure_records_the_gateway_answer_the_scanner_saw():
    entry, _size = _gateway_exchange(
        "GET", "http://127.0.0.1:9/items?id=1", [("Authorization", f"Bearer {BEARER}")], b"",
        502, "Bad Gateway", [], b"",
    )
    assert entry["request"]["headers"] == [
        {"name": "Authorization", "value": f"Bearer {BEARER}"}]
    assert entry["response"]["status"] == 502
    assert entry["response"]["content"] == {"size": 0, "text": ""}


def test_gateway_records_bodies_as_sqlmap_har_does():
    entry, _size = _gateway_exchange(
        "POST", "http://127.0.0.1:9/login", [], b"\xff\xfe", 200, "OK",
        [("Content-Encoding", "gzip")], gzip.compress("caf\u00e9".encode()),
    )
    assert entry["request"]["postData"] == {"encoding": "base64", "text": "//4="}
    assert entry["response"]["content"] == {"size": 5, "text": "caf\u00e9"}
    unread, _size = _gateway_exchange(
        "GET", "http://127.0.0.1:9/", [], b"", 200, "OK", [("Content-Encoding", "br")], b"x",
    )
    assert unread["response"]["content"]["truncated"] is True


def test_content_codings_are_undone_exactly_or_not_at_all():
    body = b'{"access_token": "' + TOKEN.encode() + b'"}'
    raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw = raw_deflate.compress(body) + raw_deflate.flush()
    assert _gateway_decoded("", body) == body
    assert _gateway_decoded("identity", body) == body
    assert _gateway_decoded("gzip", gzip.compress(body)) == body
    assert _gateway_decoded("x-gzip", gzip.compress(body)) == body
    assert _gateway_decoded("deflate", zlib.compress(body)) == body
    assert _gateway_decoded("deflate", raw) == body
    # Codings applied in order, undone last first.
    assert _gateway_decoded("deflate, gzip", gzip.compress(zlib.compress(body))) == body
    for coding, data in (
        ("br", body),                                   # unknown coding
        ("gzip", gzip.compress(body)[:-6]),             # stream cut short
        ("gzip", gzip.compress(body) + b"trailing"),    # bytes past the stream
        ("gzip", body),                                 # not gzip at all
    ):
        assert _gateway_decoded(coding, data) is None


def test_inflation_past_the_log_limit_is_not_recorded(monkeypatch):
    monkeypatch.setattr(sqlmap_module, "_GATEWAY_LOG_MAX_BYTES", 1024)
    assert _gateway_decoded("gzip", gzip.compress(b"a" * 1024)) == b"a" * 1024
    assert _gateway_decoded("gzip", gzip.compress(b"a" * 1025)) is None
