"""Synthetic local HTTP acceptance for the standalone read service and its Next gateway."""

import hashlib
import json
import os
import select
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from urllib.parse import urlsplit

import httpx
import pytest
from test_original_preservation import server as publication_server
from test_original_preservation import setup as receipt_store  # noqa: F401
from test_original_preservation import submit
from test_reporter_workflow import ScriptedEngine

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.report.reporter import EvidenceBindingSpec
from base_harness.run_db import NAME, RunDB
from base_harness.types import ObjectiveSpec

RUN = "001-fixture"
DETAIL = f"/runs/{RUN}"
REVISIONS = DETAIL + "/report/revisions"
WEB = Path(__file__).resolve().parents[1] / "artex-web"
GATEWAY = WEB / "read-gateway.mjs"
NODE = shutil.which("node")
# The read gateway is plain Node; only the Artex UI pages need a Next build.
GATEWAY_READY = bool(NODE) and GATEWAY.is_file()
UI_BUILT = GATEWAY_READY and (WEB / ".next/BUILD_ID").is_file() and (WEB / "node_modules").is_dir()
PYTHON_ENTRY = [
    sys.executable,
    "-m",
    "base_harness.read_runs",
]


@contextmanager
def listening(command, *, cwd, env=None, stop=signal.SIGTERM):
    with subprocess.Popen(
        command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as process:
        try:
            assert select.select([process.stdout], [], [], 15)[0], "server startup timed out"
            url = process.stdout.readline().strip()
            if not url:
                assert process.poll() is not None or process.wait(5) is not None
                pytest.fail(process.stderr.read())
            assert url.startswith("http://127.0.0.1:"), url
            yield url, process
        finally:
            if process.poll() is None:
                process.send_signal(stop)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            process.diagnostics = process.stderr.read()
    assert process.returncode == 0
    with pytest.raises(httpx.ConnectError):
        httpx.get(url, trust_env=False, timeout=2)
    with socket.socket() as rebound:
        rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rebound.bind(("127.0.0.1", urlsplit(url).port))


def read_service(root, *args, stop=signal.SIGTERM):
    return listening(
        [*PYTHON_ENTRY, "--out-dir", str(root), "--port", "0", *args], cwd=root, stop=stop
    )


def snapshot(root):
    return {
        file.relative_to(root): (
            hashlib.sha256(file.read_bytes()).hexdigest(),
            file.stat().st_mtime_ns,
        )
        if file.is_file()
        else None
        for file in root.rglob("*")
    }


def request(url, method, target, *, hosts=None, body=None, headers=()):
    address = urlsplit(url)
    conn = HTTPConnection(address.hostname, address.port, timeout=5)
    try:
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        for host in hosts if hosts is not None else [address.netloc]:
            conn.putheader("Host", host)
        for name, value in headers:
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


@pytest.fixture
def archives(tmp_path, monkeypatch):
    source = tmp_path / "author"
    manager = Harness(HarnessConfig(log_dir=source), model=object(), tools=()).create_manager()
    manager._factory = lambda _spec, directory: ScriptedEngine(directory)
    published = {}
    write_report = RunDB.publish

    def capture(db, run, revision, meta, json_bytes, markdown_bytes, *, previous):
        write_report(db, run, revision, meta, json_bytes, markdown_bytes, previous=previous)
        published[revision] = {"json": json_bytes, "markdown": markdown_bytes}

    monkeypatch.setattr(RunDB, "publish", capture)
    try:
        manager.run(ObjectiveSpec("synthetic read service"), run_id=RUN)
        manager.update_report(
            RUN,
            auto_discover=False,
            bindings_by_vulnerability={
                "v-a": [EvidenceBindingSpec("tx-a", field="/response/body/text", quote="hello-a")]
            },
        )
        manager.update_report(RUN, note="later revision", auto_discover=False)
    finally:
        manager.shutdown()
    root = tmp_path / "read-root"
    (root / RUN).mkdir(parents=True)
    mounted = root / "renamed.db"
    writer = RunDB(source / RUN / NAME)
    writer.backup(root / RUN / NAME)
    writer.backup(mounted)
    source.rename(tmp_path / "isolated-original")
    return root, mounted, published[1]


def assert_saved_publication(client, prefix, expected):
    detail = client.get(prefix + DETAIL)
    assert detail.status_code == 200
    assert (detail.json()["run_id"], detail.json()["status"]) == (RUN, "completed")
    history = client.get(prefix + REVISIONS)
    assert history.status_code == 200
    assert [r["revision"] for r in history.json()["revisions"]] == [0, 1, 2]
    for fmt in ("json", "markdown"):
        response = client.get(f"{prefix}{REVISIONS}/1/published/{fmt}")
        assert response.status_code == 200
        assert response.content == expected[fmt]
        if fmt == "json":
            report = response.json()
            finding = next(v for v in report["vulnerabilities"] if v["vulnerability_id"] == "v-a")
            citation = next(
                s
                for s in report["evidence_snapshots"]
                if s["snapshot_id"] in finding["snapshot_ids"]
            )
            assert (citation["run_id"], citation["transaction_id"], citation["quote"]) == (
                RUN,
                "tx-a",
                "hello-a",
            )
            assert citation["quote_span"] == {"start": 0, "end": 7, "unit": "codepoint"}


def assert_denials(url, prefix):
    bad_host = "foreign.invalid"
    native_host = urlsplit(url).netloc
    assert request(url, "GET", prefix + "/runs", hosts=[bad_host])[0] == 403
    assert request(url, "GET", prefix + "/runs", hosts=[native_host, bad_host])[0] == 403
    for method in ("HEAD", "OPTIONS", "DELETE"):
        assert request(url, method, prefix + "/runs")[0] == 405
    for route, payload in (
        ("/runs", {"objective": "synthetic", "run_id": "must-not-start"}),
        (f"{DETAIL}/report", {"note": "must not change", "auto_discover": False}),
        (f"{DETAIL}/cancel", {"reason": "synthetic"}),
        (f"{DETAIL}/revalidate", {"note": "synthetic"}),
        (f"{DETAIL}/exports", {"format": "json"}),
    ):
        assert request(url, "POST", prefix + route, body=json.dumps(payload).encode())[0] == 405
    for route in (
        f"{DETAIL}/cancel",
        f"{DETAIL}/report",
        f"{DETAIL}/revalidate",
        f"{DETAIL}/export?format=json",
        f"{DETAIL}/exports/csv",
        f"{REVISIONS}/1/exports/json",
        f"{REVISIONS}/1/exports/evidence_zip",
        f"{DETAIL}/events/raw",
    ):
        assert request(url, "GET", prefix + route)[0] == 404
    for target in (
        prefix + "/runs?status=running&status=queued",
        prefix + "/runs?status=",
        prefix + "/runs?",
        prefix + "/runs?path=renamed.db",
        prefix + DETAIL + "?foo=bar",
        prefix + "/runs/",
        prefix + "/runs#fragment",
        prefix + "/runs//" + RUN,
        prefix + "/runs/%30" + RUN[1:],
        prefix + "/runs/../runs",
        "/" + prefix + "/runs",
        "http://foreign.invalid" + prefix + "/runs",
    ):
        assert request(url, "GET", target)[0] in (400, 404), target
    assert request(url, "GET", prefix + "/runs", body=b"x")[0] == 400
    assert request(url, "GET", prefix + "/runs", headers=[("Expect", "100-continue")])[0] == 400


def test_reader_denials_and_standalone_publications(archives):
    root, mount, expected = archives
    before = snapshot(root)
    with (
        read_service(root, stop=signal.SIGINT) as (url, service),
        httpx.Client(base_url=url, trust_env=False) as client,
    ):
        initial = client.get("/runs")
        assert initial.status_code == 200 and initial.json() == {"runs": [], "total": 0}
        assert_denials(url, "")
        assert client.get("/runs").json() == initial.json()
        assert_saved_publication(client, "", expected)
    assert snapshot(root) == before
    assert audit_codes(service) >= {"invalid_host", "method_not_allowed", "not_found"}
    empty_root = root / "empty"
    empty_root.mkdir()
    before = snapshot(root)
    with (
        read_service(empty_root, "--mount", str(mount)) as (url, _),
        httpx.Client(base_url=url, trust_env=False) as client,
    ):
        assert client.get("/runs?status=completed").json()["runs"][0]["run_id"] == RUN
        assert client.get("/runs?status=running").json() == {"runs": [], "total": 0}
        assert_saved_publication(client, "", expected)
    assert snapshot(root) == before


def audit_codes(process):
    return {
        entry["code"]
        for line in process.diagnostics.splitlines()
        if (entry := json.loads(line))["event"] == "read_request_denied"
    }


def web_service(upstream, *, stop=signal.SIGTERM):
    """The archive read gateway of artex-web, standalone (`/api/...`, no pages)."""
    env = {
        **os.environ,
        "HARNESS_READ_PORT": str(urlsplit(upstream).port),
        "HARNESS_UI_PORT": "0",
    }
    return listening([NODE, str(GATEWAY)], cwd=WEB, env=env, stop=stop)


@contextmanager
def artex_service(upstream):
    """The built Artex UI (`node server.mjs`) reading `upstream` through /api/harness-read."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        jobs_port = sock.getsockname()[1]
    env = {
        **os.environ,
        "ARTEX_UI_PORT": str(port),
        "HARNESS_JOBS_PORT": str(jobs_port),
        "HARNESS_READ_PORT": str(urlsplit(upstream).port),
    }
    with subprocess.Popen(
        [NODE, "server.mjs"], cwd=WEB, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True,
    ) as process:
        try:
            deadline = time.monotonic() + 30
            while True:  # Next.js may print notices before the ready line
                remaining = deadline - time.monotonic()
                assert remaining > 0 and select.select([process.stdout], [], [], remaining)[0]
                line = process.stdout.readline()
                assert line or process.poll() is None, "artex-web exited before it was ready"
                if "Artex local UI:" in line:
                    break
            yield f"http://127.0.0.1:{port}"
        finally:
            process.terminate()
            process.wait(timeout=10)


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_read_gateway_with_real_read_service(archives):
    root, mount, expected = archives
    empty_root = root / "empty"
    empty_root.mkdir()
    before = snapshot(root)
    with (
        read_service(empty_root, "--mount", str(mount)) as (api, upstream),
        web_service(api, stop=signal.SIGINT) as (web, frontend),
        httpx.Client(base_url=web, trust_env=False) as client,
    ):
        # Pages are artex-web's (/function/archive/); the gateway serves only the read API.
        assert client.get("/").status_code == 404
        initial = client.get("/api/runs")
        assert initial.status_code == 200 and initial.json()["total"] == 1
        assert client.get("/api/runs?status=running").json() == {"runs": [], "total": 0}
        assert_denials(web, "/api")
        assert client.get("/api/runs").json() == initial.json()
        assert_saved_publication(client, "/api", expected)
    assert audit_codes(frontend) >= {"invalid_host", "method_not_allowed", "not_found"}
    assert audit_codes(upstream) == set()
    assert snapshot(root) == before


def test_read_startup_rejects_invalid_inputs_without_writing(archives):
    root, mount, _ = archives
    empty_root = root / "empty"
    empty_root.mkdir()
    long_id = root / "long.db"
    RunDB(long_id).initialize("L" * 65)
    unpublishable = root / "only-initialized.db"
    RunDB(unpublishable).initialize("unpublished")
    sidecar = Path(f"{mount}-shm")
    sidecar.touch()
    before = snapshot(root)

    def refuses(out, *args, match):
        proc = subprocess.run(
            [*PYTHON_ENTRY, "--out-dir", str(out), "--port", "0", *args],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert proc.returncode != 0 and not proc.stdout
        assert match in proc.stderr

    refuses(root / "missing", match="existing directory")
    refuses(empty_root, "--receipt-public-key", "00", match="64-character")
    refuses(empty_root, "--mount", str(long_id), match="HTTP identifier range")
    refuses(empty_root, "--mount", str(unpublishable), match="report revision not published")
    refuses(empty_root, "--mount", str(mount), match="standalone archive snapshot required")
    assert snapshot(root) == before
    sidecar.unlink()
    before = snapshot(root)
    refuses(root, "--mount", str(mount), match="conflicts")
    refuses(empty_root, "--mount", str(mount), "--mount", str(mount), match="already registered")
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        refuses(empty_root, "--port", str(occupied.getsockname()[1]), match="in use")
    assert snapshot(root) == before


def test_known_archive_with_wal_is_refused_without_creating_shm(archives):
    root, _, _ = archives
    source = root / RUN / NAME
    held_db = root / "working.db"
    shutil.copyfile(source, held_db)
    with closing(sqlite3.connect(held_db)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        writer.execute("PRAGMA user_version=2")
        writer.commit()
        wal_path = Path(f"{held_db}-wal")
        assert wal_path.stat().st_size > 0
        shutil.copyfile(wal_path, f"{source}-wal")
        before = snapshot(root)
        with (
            read_service(root) as (url, _),
            httpx.Client(base_url=url, trust_env=False) as client,
        ):
            for path in (DETAIL, REVISIONS, REVISIONS + "/1/published/json"):
                response = client.get(path)
                assert response.status_code == 503
                assert response.json()["error"]["code"] == "traffic_store_busy"
        assert snapshot(root) == before
        assert not Path(f"{source}-shm").exists()


def test_reader_checks_original_receipt_with_pinned_public_key(receipt_store):  # noqa: F811
    vault, private, root, public, _ = receipt_store
    run = "/runs/run_one"
    posted = run + "/report"
    with publication_server(root, public, True) as client:
        receipt = json.loads(submit(vault, private, root).stdout)["evidence_id"]
        response = client.post(posted, json={"original_evidence_ids": [receipt]})
        assert response.status_code == 200
    db = RunDB(root / "run_one" / NAME)
    published = {fmt: db.report("run_one", fmt, 1) for fmt in ("json", "markdown")}
    before = snapshot(root)
    for args in (
        ["--receipt-public-key", public.hex().upper()],
        [],
        ["--receipt-public-key", bytes(32).hex()],
    ):
        with (
            read_service(root, *args) as (url, _),
            httpx.Client(base_url=url, trust_env=False) as client,
        ):
            for fmt, content in published.items():
                response = client.get(f"{posted}/revisions/1/published/{fmt}")
                if args and args[1] == public.hex().upper():
                    assert response.status_code == 200 and response.content == content
                else:
                    assert response.status_code == 422
                    assert response.json()["error"]["code"] == "original_reference_unverifiable"
    assert snapshot(root) == before


def test_reader_starts_without_model_imports_or_outbound_connections(tmp_path):
    guarded = """
import sys
def audit(event, _args):
    if event == "socket.connect":
        raise AssertionError("archive service made an outbound connection")
sys.addaudithook(audit)
from base_harness.read_runs import main
exit_code = main(sys.argv[1:])
assert not {"base_harness.app", "base_harness.model", "openai"} & sys.modules.keys()
raise SystemExit(exit_code)
"""
    command = [sys.executable, "-c", guarded, "--out-dir", str(tmp_path), "--port", "0"]
    env = {"PYTHONPATH": str(WEB.parent / "src")}
    with socket.socket() as partial, listening(command, cwd=tmp_path, env=env) as (url, _):
        response = httpx.get(url + "/runs", trust_env=False)
        assert response.status_code == 200
        assert response.json() == {"runs": [], "total": 0}
        partial.connect(("127.0.0.1", urlsplit(url).port))
        partial.sendall(b"GET /runs HTTP/1.1\r\n")
    assert list(tmp_path.iterdir()) == []


@contextmanager
def synthetic_upstream():
    calls = []
    finished = Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, dict(self.headers)))
            route = self.path.removeprefix("/runs/")
            if route == "hang":
                finished.wait(timeout=20)
                return
            body = b'{"runs":[],"total":0}\r\n'
            status = {"redirect": 302, "upgrade": 101, "failure": 500, "busy": 503}.get(route, 200)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "private-cookie=value")
            if route == "redirect":
                self.send_header("Location", "/runs/unwanted")
            if route == "upgrade":
                self.send_header("Connection", "upgrade")
                self.send_header("Upgrade", "websocket")
            if route == "encoded":
                self.send_header("Content-Encoding", "gzip")
            length = {
                "partial": len(body) + 1,
                "overrun": len(body) - 1,
                "oversize": 17 * 1024 * 1024,
            }.get(route, len(body))
            self.send_header("Content-Length", str(length))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", calls
        finally:
            finished.set()
            server.shutdown()
            thread.join(timeout=2)


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_gateway_fails_closed_and_filters_headers():
    with (
        synthetic_upstream() as (upstream, calls),
        web_service(upstream) as (web, frontend),
        httpx.Client(base_url=web, trust_env=False, timeout=16) as client,
    ):
        assert_denials(web, "/api")
        assert client.get("/?_rsc=sample").status_code == 404
        for target in ("/_next/image", "/_next/data/example", "/index.html"):
            assert client.get(target).status_code == 404
        assert request(web, "POST", "/", headers=[("Next-Action", "test")])[0] == 405
        assert (
            request(
                web,
                "GET",
                "/api/runs",
                headers=[("Connection", "upgrade"), ("Upgrade", "websocket")],
            )[0]
            == 400
        )
        assert request(web, "CONNECT", "127.0.0.1:1")[0] == 405
        assert calls == []
        response = client.get(
            "/api/runs",
            headers={
                "Cookie": "secret=1",
                "Authorization": "Bearer test",
                "X-Forwarded-Host": "foreign.invalid",
            },
        )
        assert response.status_code == 200 and response.content == b'{"runs":[],"total":0}\r\n'
        assert "set-cookie" not in response.headers
        assert response.headers["Cache-Control"] == "no-store"
        assert {key.lower() for key in calls[0][1]} == {"host", "connection"}
        assert calls[0][1]["Host"] == urlsplit(upstream).netloc
        for leaf, code in (
            ("redirect", "upstream_redirect"),
            ("upgrade", "upstream_incomplete"),
            ("encoded", "upstream_encoding"),
            ("partial", "upstream_incomplete"),
            ("overrun", "upstream_incomplete"),
            ("oversize", "upstream_too_large"),
            ("hang", "upstream_timeout"),
        ):
            response = client.get(f"/api/runs/{leaf}")
            assert response.status_code == 502
            assert response.json()["error"]["code"] == code
            assert "location" not in response.headers
        assert "/runs/unwanted" not in [call[0] for call in calls]
        assert client.get("/api/runs/failure").status_code == 500
        assert client.get("/api/runs/busy").status_code == 503
    assert audit_codes(frontend) >= {"upgrade_not_allowed", "method_not_allowed"}


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_gateway_distinguishes_unreachable_reader_and_stops_with_partial_request():
    with socket.socket() as no_listener, socket.socket() as partial:
        no_listener.bind(("127.0.0.1", 0))
        not_running = f"http://127.0.0.1:{no_listener.getsockname()[1]}"
        with web_service(not_running) as (web, _):
            response = httpx.get(web + "/api/runs", trust_env=False)
            assert response.status_code == 502
            assert response.json()["error"]["code"] == "upstream_unavailable"
            partial.connect(("127.0.0.1", urlsplit(web).port))
            partial.sendall(b"GET /api/runs HTTP/1.1\r\n")


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_gateway_invalid_port_and_bind_failure(tmp_path):
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        for overrides, reason in (
            ({"HARNESS_READ_PORT": "0"}, "HARNESS_READ_PORT"),
            ({"HARNESS_UI_PORT": str(occupied.getsockname()[1])}, "EADDRINUSE"),
        ):
            env = {
                **os.environ,
                "HARNESS_READ_PORT": "8765",
                "HARNESS_UI_PORT": "0",
                **overrides,
            }
            result = subprocess.run(
                [NODE, str(GATEWAY)],
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            assert result.returncode == 1 and result.stdout == ""
            assert reason in result.stderr
    assert list(tmp_path.iterdir()) == []
