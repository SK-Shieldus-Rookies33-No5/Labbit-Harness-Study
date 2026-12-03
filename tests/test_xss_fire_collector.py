"""Real HTTP and SQLite contracts for managed XSS fire collection."""

from __future__ import annotations

import base64
import http.client
import json
import sqlite3
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from base_harness.xss_fire import XssFireError, XssFireStore, probe_script_url
from base_harness.xss_fire.collector import XssFireCollector


@pytest.fixture
def running_collector(tmp_path):
    store = XssFireStore(tmp_path / "xss-fires.sqlite3")
    with XssFireCollector(store, port=0) as collector:
        yield store, collector


def _metadata(event_id: str) -> dict:
    return {
        "event_id": event_id,
        "page_uri": "https://bank.example/admin/inquiries/42",
        "origin": "https://bank.example",
        "referrer": "https://bank.example/admin/inquiries",
        "user_agent": "LabBrowser/1.0",
        "browser_time": "2026-12-03T09:00:00+09:00",
        "in_iframe": True,
    }


def test_probe_get_is_not_fire_and_later_callback_survives_restart(running_collector):
    store, collector = running_collector
    probe = store.issue_probe(
        run_id="scan-1", worker_run_id="worker-1", candidate_id="input_abc",
        template_id="script_src",
    )
    probe_id = probe["probe_id"]
    base = collector.public_base_url
    with httpx.Client(trust_env=False, timeout=10) as client:
        script = client.get(probe_script_url(probe_id, base))
        assert script.status_code == 200
        assert script.headers["content-type"].startswith("application/javascript")
        assert b"html2canvas" in script.content
        assert probe_id.encode() in script.content
        assert store.list_fires(run_id="scan-1") == []

        bound = store.bind_request(
            probe_id, request_call_id="http-call-9", method="POST",
            url="https://bank.example/api/inquiries?token=secret-value",
            location="json_body", parameter="content",
            request_snapshot={
                "content_type": "application/json",
                "body_field_names": ["content", "subject"],
                "request_preview": "POST /api/inquiries content=__xss_fire",
            },
        )
        assert bound["status"] == "sent"
        assert "secret-value" not in json.dumps(bound)
        event_id = "a" * 32
        response = client.post(
            f"{base}/fire/{probe_id}", content=json.dumps(_metadata(event_id)),
            headers={"Content-Type": "text/plain"},
        )
        assert response.status_code == 202
        fire_id = response.json()["fire_id"]
        assert response.json()["duplicate"] is False
        assert store.get_fire(fire_id)["source_kind"] == "self_reported_callback"
        assert store.get_fire(fire_id)["artifacts"]["screenshot"]["status"] == "missing"

        png = b"\x89PNG\r\n\x1a\n" + b"small-fixture-image"
        dom = "<html><body><script>alert(1)</script></body></html>"
        evidence = {
            "event_id": event_id,
            "dom": dom,
            "cookies": "session=visible-only",
            "capture_status": {"dom": "complete", "cookies": "complete"},
        }
        upload = client.post(
            f"{base}/fire/{probe_id}/evidence", content=json.dumps(evidence),
            headers={"Content-Type": "text/plain"},
        )
        assert upload.status_code == 202
        image = client.post(
            f"{base}/fire/{probe_id}/evidence",
            content=json.dumps({
                "event_id": event_id,
                "screenshot_data_url": "data:image/png;base64," + base64.b64encode(png).decode(),
                "capture_status": {"screenshot": "complete"},
            }),
            headers={"Content-Type": "text/plain"},
        )
        assert image.status_code == 202
        assert client.get(f"{base}/fires/{fire_id}").status_code == 404
        assert client.get(f"{base}/artifacts/{fire_id}/cookies").status_code == 404

    reopened = XssFireStore(store.path)
    restored = reopened.get_fire(fire_id)
    assert restored is not None
    assert restored["run_id"] == "scan-1"
    assert restored["page_uri"] == _metadata(event_id)["page_uri"]
    assert restored["in_iframe"] is True
    assert restored["source"]["request_call_id"] == "http-call-9"
    assert restored["source"]["url"] == (
        "https://bank.example/api/inquiries?token=[redacted]"
    )
    assert reopened.get_artifact(fire_id, "dom") == ("text/html; charset=utf-8", dom.encode())
    assert reopened.get_artifact(fire_id, "cookies") == (
        "text/plain; charset=utf-8", b"session=visible-only"
    )
    assert reopened.get_artifact(fire_id, "screenshot") == ("image/png", png)


def test_duplicate_and_rejected_callbacks_do_not_mutate_evidence(running_collector):
    store, collector = running_collector
    probe_id = store.issue_probe(run_id="scan-2", worker_run_id="worker-2")["probe_id"]
    base = collector.public_base_url
    event_id = "b" * 32
    with httpx.Client(trust_env=False, timeout=10) as client:
        first = client.post(f"{base}/fire/{probe_id}", json=_metadata(event_id))
        assert first.status_code == 202
        duplicate = client.post(f"{base}/fire/{probe_id}", json=_metadata(event_id))
        assert duplicate.status_code == 202
        assert duplicate.json()["fire_id"] == first.json()["fire_id"]
        assert duplicate.json()["duplicate"] is True
        assert store.get_probe(probe_id)["fire_count"] == 1
        changed = _metadata(event_id)
        changed["page_uri"] = "https://bank.example/admin/other"
        assert client.post(f"{base}/fire/{probe_id}", json=changed).status_code == 409
        assert store.get_probe(probe_id)["fire_count"] == 1

        unknown = client.post(
            f"{base}/fire/__xss_fire_{'f' * 32}", json=_metadata("c" * 32)
        )
        assert unknown.status_code == 404
        assert len(store.list_fires()) == 1

        oversized = client.post(
            f"{base}/fire/{probe_id}/evidence",
            json={"event_id": event_id, "dom": "x" * (2_097_152 + 1)},
        )
        assert oversized.status_code == 413
        assert store.get_fire(first.json()["fire_id"])["artifacts"]["dom"]["status"] == "missing"

        bad_png = client.post(
            f"{base}/fire/{probe_id}/evidence",
            json={"event_id": event_id, "screenshot_data_url": "data:image/png;base64,AAAA"},
        )
        assert bad_png.status_code == 400
        assert store.get_artifact(first.json()["fire_id"], "screenshot") is None

        missing_event = client.post(f"{base}/fire/{probe_id}", json={"page_uri": "x"})
        assert missing_event.status_code == 400
        assert len(store.list_fires()) == 1

        nested = "[" * 1500 + "0" + "]" * 1500
        deeply_nested = client.post(
            f"{base}/fire/{probe_id}", content=nested,
            headers={"Content-Type": "text/plain"},
        )
        assert deeply_nested.status_code == 400
        assert deeply_nested.json()["error"]["code"] == "invalid_body"
        assert len(store.list_fires()) == 1
        raw = http.client.HTTPConnection("127.0.0.1", collector.address[1], timeout=5)
        try:
            raw.putrequest("POST", f"/fire/{probe_id}")
            raw.putheader("Content-Type", "text/plain")
            raw.putheader("Content-Length", "9" * 5000)
            raw.endheaders()
            oversized_length = raw.getresponse()
            assert oversized_length.status == 413
            assert json.loads(oversized_length.read())["error"]["code"] == "body_too_large"
        finally:
            raw.close()
        assert len(store.list_fires()) == 1
        next_fire = client.post(f"{base}/fire/{probe_id}", json=_metadata("3" * 32))
        assert next_fire.status_code == 202
        assert store.get_probe(probe_id)["fire_count"] == 2


def test_failed_capture_and_retention_keep_fire_metadata(running_collector):
    store, collector = running_collector
    probe_id = store.issue_probe(run_id="scan-3", worker_run_id="worker-3")["probe_id"]
    base = collector.public_base_url
    event_id = "d" * 32
    with httpx.Client(trust_env=False, timeout=10) as client:
        fire = client.post(f"{base}/fire/{probe_id}", json=_metadata(event_id))
        assert fire.status_code == 202
        fire_id = fire.json()["fire_id"]
        failed = client.post(
            f"{base}/fire/{probe_id}/evidence",
            json={
                "event_id": event_id,
                "dom": "<html>captured</html>",
                "capture_status": {"dom": "complete", "screenshot": "failed"},
                "capture_errors": {"screenshot": "canvas blocked by CSP"},
            },
        )
        assert failed.status_code == 202
    result = store.get_fire(fire_id)
    assert result["artifacts"]["dom"]["status"] == "complete"
    assert result["artifacts"]["screenshot"]["status"] == "failed"
    assert result["artifacts"]["screenshot"]["error"] == "canvas blocked by CSP"
    assert store.get_artifact(fire_id, "screenshot") is None

    old = (datetime.now(UTC) - timedelta(days=31)).isoformat(timespec="seconds")
    with sqlite3.connect(store.path) as connection:
        old_blob = connection.execute(
            "SELECT compressed FROM artifacts WHERE fire_id=? AND kind='dom'", (fire_id,)
        ).fetchone()[0]
        connection.execute("UPDATE fires SET received_at=? WHERE fire_id=?", (old, fire_id))
    with XssFireCollector(store, port=0):
        # Starting a collector enforces the default 30-day raw artifact retention.
        pass
    assert store.purge_artifacts(retention_days=30) == 0
    assert store.get_artifact(fire_id, "dom") is None
    assert old_blob not in store.path.read_bytes()
    wal = store.path.with_name(store.path.name + "-wal")
    if wal.exists():
        assert old_blob not in wal.read_bytes()
        assert wal.stat().st_size == 0
    retained = XssFireStore(store.path).get_fire(fire_id)
    assert retained["page_uri"] == _metadata(event_id)["page_uri"]
    assert retained["artifacts"]["dom"]["error"] == "retention_expired"


def test_delayed_binding_and_expired_probe_reject_new_fires(running_collector):
    store, collector = running_collector
    probe_id = store.issue_probe(
        run_id="scan-later", worker_run_id="worker-later", ttl_seconds=60,
    )["probe_id"]
    base = collector.public_base_url
    event_id = "e" * 32
    with httpx.Client(trust_env=False, timeout=10) as client:
        unbound = client.post(f"{base}/fire/{probe_id}", json=_metadata(event_id))
        assert unbound.status_code == 202
        fire_id = unbound.json()["fire_id"]
        assert store.get_fire(fire_id)["source"] is None
        store.bind_request(
            probe_id, request_call_id="late-call", method="GET",
            url="https://bank.example/search?q=probe&session_token=private",
            location="query", parameter="q", delivery_state="delivery_unknown",
            request_snapshot={
                "request_preview": "GET /search?q=probe; Authorization: Bearer secret"
            },
        )
        linked = XssFireStore(store.path).get_fire(fire_id)
        assert linked["source"]["request_call_id"] == "late-call"
        assert linked["source"]["delivery_state"] == "delivery_unknown"
        assert "private" not in json.dumps(linked)
        assert "Bearer secret" not in json.dumps(linked)

        past = (datetime.now(UTC) - timedelta(seconds=1)).isoformat(timespec="seconds")
        with sqlite3.connect(store.path) as connection:
            connection.execute("UPDATE probes SET expires_at=? WHERE probe_id=?", (past, probe_id))
        assert client.get(probe_script_url(probe_id, base)).status_code == 410
        expired = client.post(f"{base}/fire/{probe_id}", json=_metadata("f" * 32))
        assert expired.status_code == 410
        assert len(store.list_fires(run_id="scan-later")) == 1
        assert store.get_probe(probe_id)["status"] == "callback_received"

        mismatched = _metadata("g" * 32)
        mismatched["origin"] = "https://elsewhere.example"
        assert client.post(f"{base}/fire/{probe_id}", json=mismatched).status_code == 400


def test_forwarded_ip_requires_explicit_trusted_proxy(tmp_path):
    store = XssFireStore(tmp_path / "xss-fires.sqlite3")
    with XssFireCollector(store, port=0) as untrusted:
        first_id = store.issue_probe(run_id="ip-run", worker_run_id="ip-worker")["probe_id"]
        with httpx.Client(trust_env=False, timeout=10) as client:
            response = client.post(
                f"{untrusted.public_base_url}/fire/{first_id}",
                json=_metadata("1" * 32),
                headers={"X-Forwarded-For": "198.51.100.2"},
            )
            assert response.status_code == 202
            assert store.get_fire(response.json()["fire_id"])["remote_ip"] == "127.0.0.1"

    with XssFireCollector(
        store, port=0, trusted_proxies=("127.0.0.1/32",),
    ) as trusted:
        second_id = store.issue_probe(run_id="ip-run", worker_run_id="ip-worker")["probe_id"]
        with httpx.Client(trust_env=False, timeout=10) as client:
            options = client.options(f"{trusted.public_base_url}/fire/{second_id}")
            assert options.status_code == 204
            assert options.headers["access-control-allow-origin"] == "*"
            response = client.post(
                f"{trusted.public_base_url}/fire/{second_id}",
                json=_metadata("2" * 32),
                headers={"X-Forwarded-For": "203.0.113.9, 198.51.100.2"},
            )
            assert response.status_code == 202
            assert store.get_fire(response.json()["fire_id"])["remote_ip"] == "198.51.100.2"


def test_retention_reports_busy_checkpoint_and_can_retry(tmp_path):
    store = XssFireStore(tmp_path / "xss-fires.sqlite3")
    probe_id = store.issue_probe(run_id="busy-run", worker_run_id="busy-worker")["probe_id"]
    fire, _ = store.record_fire(probe_id, _metadata("9" * 32), remote_ip="127.0.0.1")
    store.record_evidence(probe_id, {
        "event_id": "9" * 32, "dom": "<html>private</html>",
    })
    old = (datetime.now(UTC) - timedelta(days=31)).isoformat(timespec="seconds")
    with sqlite3.connect(store.path) as connection:
        connection.execute("UPDATE fires SET received_at=? WHERE fire_id=?", (old, fire["fire_id"]))

    reader = sqlite3.connect(store.path)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM artifacts").fetchone()
    try:
        with pytest.raises(XssFireError) as raised:
            store.purge_artifacts(retention_days=30)
        assert raised.value.code == "retention_checkpoint_busy"
    finally:
        reader.rollback()
        reader.close()
    assert store.get_artifact(fire["fire_id"], "dom") is None
    assert store.purge_artifacts(retention_days=30) == 0
