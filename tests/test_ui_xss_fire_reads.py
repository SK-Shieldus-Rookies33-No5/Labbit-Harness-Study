"""Run-owner reads of durable XSS fire metadata and inert artifacts."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from base_harness.ui_jobs import UiJobServer, UiJobService
from base_harness.xss_fire import XssFireStore

_NO_PROXY = build_opener(ProxyHandler({}))


def _get(url: str, token: str | None = None, *, body: bytes | None = None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    request = Request(url, data=body, method="GET", headers=headers)
    try:
        with _NO_PROXY.open(request, timeout=5) as response:
            return response.status, dict(response.headers), response.read()
    except HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def _owned_run(service: UiJobService, owner: str, run_id: str, out_dir: Path) -> None:
    request_id = f"request-{run_id}"
    service._store.reserve_start(owner, request_id, "fixture-job", run_id)
    run_dir = out_dir / run_id
    run_dir.mkdir(parents=True)
    service._store.mark_started(owner, request_id, "fixture-job", run_id, run_dir, "fixture")


def test_xss_fire_reads_require_run_owner_and_keep_dom_inert(tmp_path: Path, monkeypatch) -> None:
    fire_db = tmp_path / "xss-fires.sqlite3"
    monkeypatch.setenv("LABBIT_XSS_FIRE_DB", str(fire_db))
    monkeypatch.setenv("LABBIT_XSS_FIRE_PUBLIC_BASE_URL", "https://collector.example.invalid")
    out_dir = tmp_path / "runs"
    service = UiJobService(
        experiments_dir=tmp_path / "experiments",
        providers_dir=tmp_path / "providers",
        out_dir=out_dir,
    )
    _owned_run(service, "alice", "run-alice", out_dir)
    _owned_run(service, "bob", "run-bob", out_dir)
    store = XssFireStore(fire_db)
    probe = store.issue_probe(
        run_id="run-alice",
        worker_run_id="worker-alice",
        candidate_id="input-content",
        template_id="html-attr",
    )
    probe_id = probe["probe_id"]
    event_id = "event_0123456789abcdef"
    raw_dom = "<html><script>alert('should-not-execute')</script></html>"
    raw_cookies = "lab-session=synthetic-cookie"
    png = b"\x89PNG\r\n\x1a\nfixture-image"
    try:
        with UiJobServer(
            service, port=0, token_principals={"token-a": "alice", "token-b": "bob"}
        ) as server:
            root = f"{server.url}/runs/run-alice/xss"
            status, _, body = _get(f"{root}/probes", "token-a")
            assert status == 200
            probes = json.loads(body)["probes"]
            assert probes[0]["fire_count"] == 0
            assert probes[0]["candidate_id"] == "input-content"
            assert (
                probes[0]["script_url"] == f"https://collector.example.invalid/probe/{probe_id}.js"
            )
            assert json.loads(_get(f"{root}/fires", "token-a")[2])["fires"] == []

            store.bind_request(
                probe_id,
                request_call_id="http-1",
                method="POST",
                url="https://bank.example.invalid/inquiry?token=do-not-show",
                location="json_body",
                parameter="content",
                delivery_state="sent",
            )
            fire, repeated = store.record_fire(
                probe_id,
                {
                    "event_id": event_id,
                    "page_uri": "https://bank.example.invalid/admin/inquiry/1",
                    "origin": "https://bank.example.invalid",
                    "referrer": "",
                    "user_agent": "fixture-browser",
                    "browser_time": "2026-12-03T01:00:00Z",
                    "in_iframe": False,
                },
                remote_ip="127.0.0.1",
            )
            assert repeated is False
            store.record_evidence(
                probe_id,
                {
                    "event_id": event_id,
                    "dom": raw_dom,
                    "cookies": raw_cookies,
                    "screenshot_data_url": "data:image/png;base64,"
                    + base64.b64encode(png).decode(),
                },
            )
            fire_id = fire["fire_id"]

            status, _, body = _get(f"{root}/fires", "token-a")
            assert status == 200
            assert len(json.loads(body)["fires"]) == 1
            assert b"do-not-show" not in body
            assert raw_dom.encode() not in body and raw_cookies.encode() not in body
            status, _, body = _get(f"{root}/fires/{fire_id}", "token-a")
            detail = json.loads(body)
            assert status == 200
            assert detail["source"]["parameter"] == "content"
            assert detail["artifacts"]["dom"]["status"] == "complete"
            assert raw_dom.encode() not in body and raw_cookies.encode() not in body

            for kind, expected in (
                ("dom", raw_dom.encode()),
                ("cookies", raw_cookies.encode()),
                ("screenshot", png),
            ):
                status, headers, content = _get(
                    f"{root}/fires/{fire_id}/artifact/{kind}", "token-a"
                )
                assert status == 200
                assert content == expected
                assert headers["Content-Disposition"].startswith("attachment;")
                assert headers["X-Content-Type-Options"] == "nosniff"
                assert headers["Content-Security-Policy"] == "sandbox"
                assert headers["Content-Type"].startswith(
                    "image/png" if kind == "screenshot" else "text/plain"
                )

            assert _get(f"{root}/fires", None)[0] == 401
            assert _get(f"{root}/fires", "token-b")[0] == 403
            assert _get(f"{server.url}/runs/run-bob/xss/fires/{fire_id}", "token-b")[0] == 404
            assert (
                _get(f"{server.url}/runs/run-bob/xss/fires/{fire_id}/artifact/dom", "token-b")[0]
                == 404
            )
            assert _get(f"{root}/fires/{fire_id}/artifact/dom?download=1", "token-a")[0] == 400
            assert _get(f"{root}/fires/{fire_id}/artifact/dom", "token-a", body=b"x")[0] == 400
    finally:
        service.close()
