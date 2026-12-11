"""BUG-14 (postmortem 14f39847 2.3, P0-1a): sqlmap stopped early still has its traffic attested.

A scan killed for its request budget or its deadline writes no `traffic.har`. The bounded
gateway forwarded every request and read every response itself, so its own exchange log
attests the scan: the run secrets it carries are registered and run-wide secret coverage
stays complete. Every case where the gateway could not record or read an exchange whole is
paired with an accepted one and still marks the coverage incomplete.

Real gateway, real TransactionStore, a scripted scanner and a loopback target; no sqlmap.
"""

from __future__ import annotations

import base64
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
    _gateway_accept_encoding,
    _gateway_decoded,
    _gateway_exchange,
    _GatewayState,
    _parse_raw_har,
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
    gateway does not decode; the body is sent base64-encoded, which the scripted scanner undoes
    as sqlmap's in-tree Brotli decoder does). `body` is how the JSON is sent: "json"
    (UTF-8), "utf16" (UTF-16 with its BOM), "utf16le" (UTF-16LE, no BOM: valid UTF-8 bytes
    with a NUL after every ASCII character), "utf8bom" (UTF-8 behind a BOM), "partial"
    (UTF-8, but the connection closes before the Content-Length it announced), "head-cut" (the
    connection closes inside the response head, before the blank line that ends it) or
    "head-whole" (a whole head without Content-Length, the body delimited by the close).
    `accept_encodings` keeps the Accept-Encoding of every request the target was sent."""

    def __init__(self, coding: str = "", *, body: str = "json") -> None:
        text = json.dumps({"items": [1], "access_token": TOKEN})
        content_type = "application/json"
        if body == "utf16":
            raw, content_type = text.encode("utf-16"), content_type + "; charset=utf-16"
        elif body == "utf16le":
            raw, content_type = text.encode("utf-16-le"), content_type + "; charset=utf-16le"
        elif body == "utf8bom":
            raw = b"\xef\xbb\xbf" + text.encode()
        else:
            raw = text.encode()
        payload = (
            gzip.compress(raw) if coding == "gzip"
            else base64.b64encode(raw) if coding == "br" else raw
        )
        announced = len(payload) + (64 if body == "partial" else 0)
        self.requests = 0
        self.accept_encodings: list[str | None] = []
        target = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                target.requests += 1
                target.accept_encodings.append(self.headers.get("Accept-Encoding"))
                if body in {"head-cut", "head-whole"}:
                    # Written raw: the head ends where the connection closes, or whole.
                    head = (f"HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n"
                            f"Set-Cookie: session={COOKIE}; HttpOnly\r\n")
                    self.wfile.write(
                        (head + "X-Cut: par").encode() if body == "head-cut"
                        else (head + "\r\n").encode() + payload
                    )
                    self.close_connection = True
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Set-Cookie", f"session={COOKIE}; HttpOnly")
                if coding:
                    self.send_header("Content-Encoding", coding)
                self.send_header("Content-Length", str(announced))
                self.end_headers()
                self.wfile.write(payload)
                self.close_connection = True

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
import http.client, json, sys, time
MODE = __MODE__
request = open(sys.argv[sys.argv.index("-r") + 1], newline="").read()
head = request.split("\r\n\r\n", 1)[0].split("\r\n")
target = head[0].split(" ")[1]
headers = dict(line.split(": ", 1) for line in head[1:])
# sqlmap's default (lib/core/settings.py): it decodes Brotli with an in-tree decoder.
headers["Accept-Encoding"] = "gzip, deflate, br"
host, port = headers.pop("Host").rsplit(":", 1)
traffic = open(sys.argv[sys.argv.index("-t") + 1], "w", encoding="utf-8")
har_path = next(arg for arg in sys.argv if arg.startswith("--har="))[len("--har="):]
# A HAR left before the stop: read, but not one the gateway's log may stand in for (or, cut
# short mid-write, one that is no JSON at all).
LEFT = {"har-list": b"[]", "har-str": b'"str"', "har-num": b"123",
        "har-badutf8": b'{"log": {"entries": []}}\xff', "har-cut": b'{"log": {"entries": [',
        "har-trailing": b'{"log": {"entries": []}} trailing',
        "har-utf16": '{"log": {"entries": []}}'.encode("utf-16-le"),
        "har-bigint": b'{"log": {"entries": [], "n": ' + b"1" * 5000 + b'}}'}
if MODE in LEFT:
    open(har_path, "wb").write(LEFT[MODE])
entries = []
for index in range({"timeout": 2, "har-omits": 2}.get(MODE, 20)):
    connection = http.client.HTTPConnection(host, int(port), timeout=5)
    probe = target if index == 0 else target.replace("id=1", f"id=1%20AND%20{index}={index}")
    connection.request("GET", probe, body=b"\xff\xfe" if MODE == "binary" else None,
                       headers=headers)
    response = connection.getresponse()
    body = response.read()
    if response.getheader("Content-Encoding") == "br":  # the in-tree decoder, stood in for
        body = __import__("base64").b64decode(body)
    elif response.getheader("Content-Encoding") == "gzip":  # decodePage, as sqlmap does
        body = __import__("gzip").decompress(body)
    # sqlmap's -t log, written as it goes: it survives the kill and is a masked artifact. The
    # page is decoded by its declared charset, as sqlmap decodes it (lib/request/basic.py).
    charset = response.msg.get_content_charset() or "utf-8"
    traffic.write(f"HTTP response [#{index + 1}] ({response.status}):\n"
                  f"Set-Cookie: {response.getheader('Set-Cookie', '')}\n\n"
                  + body.decode(charset, "replace") + "\n\n")
    traffic.flush()
    connection.close()
    # A whole HAR entry that does not carry the response body (only the gateway saw its token).
    entries.append({
        "request": {"method": "GET", "url": f"http://{host}:{port}{probe}",
                    "headers": [{"name": name, "value": value}
                                for name, value in headers.items()]},
        "response": {"status": response.status, "headers": [
            {"name": "Set-Cookie", "value": response.getheader("Set-Cookie", "")}],
            "content": {"size": 2, "text": "ok"}},
    })
    time.sleep(0.05)
if MODE == "har-omits":
    open(har_path, "w").write(json.dumps({"log": {"entries": entries}}))
    sys.exit(0)
time.sleep(30)  # stopped before it writes its HAR or its report
'''


def _scanner(path: Path, mode: str) -> Path:
    script = path / f"gateway_scanner_{mode}.py"
    script.write_text(_SCANNER.replace("__MODE__", repr(mode)))
    return script


def _scan(
    tmp_path: Path, mode: str, *, coding: str = "", body: str = "json", timeout_s: float = 600
):
    target = _Target(coding, body=body)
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


def _assert_artifacts_masked(directory: Path) -> None:
    """No secret the target sent or the scan carried is left in any artifact of the scan."""
    for path in directory.iterdir():
        text = path.read_bytes().decode("utf-8", "replace")
        for secret in (COOKIE, TOKEN, BEARER):
            assert secret not in text, (path.name, secret)


def _assert_coverage_gap(store: TransactionStore, manifest: dict, origin: str) -> None:
    """Fail closed: one producer_unattested gap, no certified absence, inventories withheld."""
    assert "secret_attestation" not in manifest
    assert store.run_secret_coverage_gaps(RUN) == {"producer_unattested": 1}
    assert store.run_secret_index_state(WORKER)[0] is False
    assert store.run_text_contains_secret(RUN, FRESH) is None
    run_wide, local = _inventories(store, origin)
    assert run_wide["withheld_reason"] == "secret_coverage_incomplete"
    assert COVERAGE_WITHHELD in json.dumps(local["issues"])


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
    assert '"access_token": "[masked]"' in traffic and TOKEN not in traffic
    _assert_artifacts_masked(directory)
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
    _assert_coverage_gap(store, manifest, target.url)
    # Review BLOCK 1: the rejected scan's traffic log is masked as fully as an attested one,
    # the response token included (the gateway saw it even where it could not attest).
    assert "Set-Cookie: session=" in (directory / "traffic.txt").read_text()
    _assert_artifacts_masked(directory)


@pytest.mark.parametrize("body", ["utf16", "utf16le", "utf8bom"])
def test_response_body_that_is_not_clean_utf8_keeps_the_coverage_gap(tmp_path, body):
    # Review BLOCK 2: a UTF-16 JSON body (with its BOM, or without one, which is valid UTF-8
    # with a NUL after every character) or a UTF-8 one behind a BOM is not the text the
    # harvest reads keyed values from, so its token went unregistered while the log attested.
    # The accepted pair is the plain UTF-8 body of the budget test above.
    store, output, manifest, directory, target = _scan(tmp_path, "budget", body=body)
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert manifest["request_count"] == target.requests == 3
    assert not (directory / "traffic.har").exists()
    _assert_coverage_gap(store, manifest, target.url)
    # The scanner decoded the page by its charset, so its traffic log names the token in
    # clear: the gateway's reading of the same body masks it.
    assert '"access_token": "[masked]"' in (directory / "traffic.txt").read_text()
    _assert_artifacts_masked(directory)


def test_interrupted_upstream_read_is_unrecorded_not_an_empty_502(tmp_path):
    # Review BLOCK 3: the upstream answered (status, a Set-Cookie, part of a token-bearing
    # body) and then closed short of its Content-Length. That is not the gateway's own 502 of
    # an upstream it never read: the exchange is unrecorded and the log cannot attest. (A
    # refused connection, nothing read, still records the 502: test_sqlmap_attestation p0_9.)
    store, output, manifest, directory, target = _scan(tmp_path, "budget", body="partial")
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert manifest["request_count"] == target.requests == 3
    assert not (directory / "traffic.har").exists()
    _assert_coverage_gap(store, manifest, target.url)
    _assert_artifacts_masked(directory)


@pytest.mark.parametrize("mode", ["har-list", "har-str", "har-num", "har-badutf8"])
def test_har_that_was_left_but_is_no_json_object_keeps_the_coverage_gap(tmp_path, mode):
    # Review BLOCK 4: a HAR left as a JSON value that is not an object, or as bytes that are
    # not UTF-8, was read (and raised UnicodeDecodeError) rather than absent: the gateway's
    # log does not stand in for it, and the scan ends with its artifacts written.
    store, output, manifest, directory, target = _scan(tmp_path, mode)
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert manifest["request_count"] == target.requests == 3
    assert not (directory / "traffic.har").exists()
    assert (directory / "traffic.har.invalid.txt").exists()
    _assert_coverage_gap(store, manifest, target.url)
    _assert_artifacts_masked(directory)


def test_har_cut_short_mid_write_is_attested_by_the_gateway_log(tmp_path):
    # The accepted pair of the case above: valid UTF-8 that is no JSON at all is a HAR write
    # the stop cut short; nothing of it can be imported, so the gateway's log attests.
    store, _output, manifest, directory, target = _scan(tmp_path, "har-cut")
    assert manifest["request_count"] == target.requests == 3
    assert (directory / "traffic.har.invalid.txt").exists()
    assert manifest["secret_attestation"] == "gateway_log"
    assert store.run_secret_coverage_gaps(RUN) == {}
    assert store.run_text_contains_secret(RUN, TOKEN) is True
    assert store.run_text_contains_secret(RUN, FRESH) is False


def test_attested_har_registers_the_secrets_only_the_gateway_saw(tmp_path):
    # Review BLOCK 5: sqlmap's HAR attests the scan but does not carry the response token the
    # gateway relayed. The run secrets are the union of both, or the token would be certified
    # absent from a later intent that carries it.
    store, _output, manifest, directory, target = _scan(tmp_path, "har-omits")
    assert manifest["request_count"] == target.requests == 2
    assert not manifest["budget_exceeded"] and not manifest["timed_out"]
    har = (directory / "traffic.har").read_text()
    assert len(json.loads(har)["log"]["entries"]) == 2
    assert "secret_attestation" not in manifest  # sqlmap's HAR attested, not the log
    assert store.run_secret_coverage_gaps(RUN) == {}
    assert store.run_secret_index_state(WORKER) == (True, 2)  # its two records imported
    for secret in (COOKIE, TOKEN, BEARER):
        assert store.run_text_contains_secret(RUN, f"intent-{secret}-x") is True
    assert store.run_text_contains_secret(RUN, FRESH) is False
    _assert_artifacts_masked(directory)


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
    # A request body that is not clean UTF-8 text never attests (Review BLOCK 2).
    assert entry["request"]["postData"] == {"encoding": "base64", "text": "//4=", "truncated": True}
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


def test_response_coding_the_gateway_cannot_undo_is_never_relayed(tmp_path):
    # Review 6.2 edge 1: sqlmap advertises and decodes Brotli in-tree; the gateway cannot.
    # Relayed as is, the page reached sqlmap's traffic log decoded, with its token in clear,
    # while the gateway's reading of the compressed bytes found nothing to mask. The gateway
    # asks the upstream only for codings it undoes, and withholds (502) a body it still cannot
    # undo: whatever the scanner reads, the gateway read first.
    store, output, manifest, directory, target = _scan(tmp_path, "budget", coding="br")
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert manifest["request_count"] == target.requests == 3
    assert not (directory / "traffic.har").exists()
    _assert_artifacts_masked(directory)
    traffic = (directory / "traffic.txt").read_text()
    assert traffic.count("(502):") == 3 and "access_token" not in traffic
    assert "Set-Cookie: session=" not in traffic
    _assert_coverage_gap(store, manifest, target.url)
    assert target.accept_encodings == ["gzip, deflate"] * 3


def test_gzip_response_is_still_relayed_and_negotiated(tmp_path):
    # The accepted pair: a coding the gateway undoes is asked for, relayed and attested.
    store, _output, manifest, directory, target = _scan(tmp_path, "budget", coding="gzip")
    assert target.accept_encodings == ["gzip, deflate"] * 3
    assert manifest["secret_attestation"] == "gateway_log"
    traffic = (directory / "traffic.txt").read_text()
    assert traffic.count("(200):") == 3
    assert '"access_token": "[masked]"' in traffic and TOKEN not in traffic


@pytest.mark.parametrize(
    ("value", "forwarded"),
    [
        ("gzip, deflate, br", "gzip, deflate"),
        ("gzip;q=0.5, br;q=1.0, zstd", "gzip;q=0.5"),
        ("br", "identity"),
        ("*", "identity"),
        ("X-GZIP, Deflate, identity", "X-GZIP, Deflate, identity"),
    ],
)
def test_forwarded_accept_encoding_names_only_codings_the_gateway_undoes(value, forwarded):
    assert _gateway_accept_encoding(value) == forwarded


@pytest.mark.parametrize("body", ["head-cut", "head-whole"])
def test_upstream_close_inside_the_response_head_is_unrecorded(tmp_path, body):
    # Review 6.2 edge 2: http.client takes EOF before the blank line that ends a response head
    # as the end of the headers, so a head cut short read as a whole 200 and attested. A head
    # closed before it ended is unrecorded; one that ended, its body delimited by the close
    # (the accepted pair), still attests.
    store, output, manifest, directory, target = _scan(tmp_path, "budget", body=body)
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert manifest["request_count"] == target.requests == 3
    assert not (directory / "traffic.har").exists()
    traffic = (directory / "traffic.txt").read_text()
    if body == "head-cut":
        _assert_coverage_gap(store, manifest, target.url)
        assert traffic.count("(502):") == 3
    else:
        assert manifest["secret_attestation"] == "gateway_log"
        assert store.run_secret_coverage_gaps(RUN) == {}
        assert store.run_text_contains_secret(RUN, TOKEN) is True
        assert traffic.count("(200):") == 3 and '"access_token": "[masked]"' in traffic
    _assert_artifacts_masked(directory)


@pytest.mark.parametrize("mode", ["har-trailing", "har-utf16", "har-bigint"])
def test_har_that_is_no_cut_short_json_keeps_the_coverage_gap(tmp_path, mode):
    # Review 6.2 edge 3: a HAR whose JSON ended and was followed by garbage, BOM-less UTF-16
    # (UTF-8 bytes with NULs), or one holding an integer past int_max_str_digits (a ValueError
    # that aborted the tool) is not a write the stop cut short: the gateway's log does not
    # stand in for it. The accepted pair is test_har_cut_short_mid_write_... above.
    store, output, manifest, directory, target = _scan(tmp_path, mode)
    assert output.findings[0].reason_code == "SCAN_REQUEST_BUDGET_EXCEEDED"
    assert manifest["request_count"] == target.requests == 3
    assert not (directory / "traffic.har").exists()
    assert (directory / "traffic.har.invalid.txt").exists()
    _assert_coverage_gap(store, manifest, target.url)
    _assert_artifacts_masked(directory)


_SQLMAP_HAR = json.dumps(
    # As sqlmap writes it (sqlmap.py: json.dump, indent=4, ASCII escapes), with every kind of
    # token a stop can cut: strings with escapes and surrogate pairs, numbers with fractions
    # and exponents, literals, and the non-finite floats json.dump writes bare.
    {"log": {"version": "1.2", "entries": [{
        "time": -12.5e-3, "size": 1024, "ok": True, "gone": False, "none": None,
        "nan": float("nan"), "inf": float("inf"), "ninf": float("-inf"), "zero": 0,
        "text": "caf\u00e9 \U0001f600 \"q\" \\ \n\t", "list": [1.5, -0.25e+10, [], {}],
    }]}},
    indent=4, separators=(",", ": "),
)


def test_only_absent_or_cut_short_hars_let_the_gateway_log_attest():
    assert _parse_raw_har(_SQLMAP_HAR.encode())[1] is False
    assert isinstance(_parse_raw_har(_SQLMAP_HAR.encode())[0], dict)
    # Every stop mid-write leaves a prefix of the document: all of them fall back.
    for end in range(len(_SQLMAP_HAR)):
        assert _parse_raw_har(_SQLMAP_HAR[:end].encode()) == (None, True), _SQLMAP_HAR[:end]
    for data in (
        b"{} trailing", b'{"log": {}}x', b"{}{}", b'{"log": {}}\x00',  # JSON that ended
        _SQLMAP_HAR.encode("utf-16-le"), _SQLMAP_HAR.encode("utf-16-be"),  # no BOM
        _SQLMAP_HAR[:40].encode("utf-16-le"),             # cut short, but not UTF-8 text
        b'{"log": {"n": ' + b"9" * 5000 + b"}}",          # int_max_str_digits
        b'{"log": {"n": ' + b"9" * 5000,                  # the same, cut short after it
        b'{"log": x', b'{"log": [1.e', b'{"log": "\\x', b'{"a": tru}',  # never JSON
        b'{"time":1.2.', b'{"time":1e2e', b'{"time":1e2.', b'{"time":1.2e+3e-',
        b'{"log": "\x01', b'{"log": "\\u12x',
    ):
        assert _parse_raw_har(data) == (None, False), data


def test_declared_charset_diverging_from_utf8_marks_truncated_and_preserves_masking():
    from base_harness.tools.builtin.sqli.sqlmap import _gateway_exchange

    # Valid ASCII/UTF-8 bytes that decode differently under declared charset=utf-7:
    # "+ACI-" in UTF-7 is '"' (ASCII 0x22), revealing a JSON access_token only under utf-7.
    raw = b'{+ACI-access_token+ACI-:+ACI-tok-utf7-secret-999+ACI-}'
    entry, _ = _gateway_exchange(
        "GET",
        "https://example.test/api",
        [],
        b"",
        200,
        "OK",
        [("Content-Type", "application/json; charset=utf-7")],
        raw,
    )
    content = entry["response"]["content"]
    assert content.get("truncated") is True
    assert '"access_token":"tok-utf7-secret-999"' in content["text"]
    assert raw.decode("utf-8") in content["text"]
