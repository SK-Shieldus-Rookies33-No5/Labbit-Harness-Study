"""The local UI must settle each planned HTTP permission before a worker runs."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.server import LocalApprovalBroker, LocalRunServer, ServerConfig
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

_SESSION_VALUE = "ApprovalSession123456789"


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


class _ApprovedGetModel:
    def __init__(self, target: str, *, with_session: bool = False) -> None:
        self.target = target
        self.with_session = with_session

    def complete(self, messages, _tools) -> ModelResponse:
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                decision = {
                    "action": "continue",
                    "summary": "Read the approved target",
                    "intents": [
                        {
                            "id": "approved-get",
                            "intent": "Read one page",
                            "task": "Request the target once",
                            "instructions": "Use http_request for one GET",
                            "tools": ["http_request"],
                            "max_steps": 2,
                            "max_tool_calls": 1,
                            "target": self.target,
                        }
                    ],
                    "permission_requests": [
                        {
                            "tool": "http_request",
                            "method": "GET",
                            "url": self.target,
                            "max_calls": 1,
                        }
                    ],
                    "permission_intents": {"0": ["approved-get"]},
                }
                return _text(json.dumps(decision))
            return _text(
                json.dumps(
                    {
                        "action": "complete",
                        "summary": "Finished",
                        "intents": [],
                    }
                )
            )
        if messages[-1].role == "user":
            args = {"url": self.target}
            if self.with_session:
                args["auth_context_id"] = "ui-phpsessid"
            return ModelResponse(
                Message("assistant", tool_calls=(ToolCall("get", "http_request", args),)),
                FinishReason.TOOL_CALLS,
            )
        return _text("The requested page was read")


@pytest.fixture
def target_server():
    requests: list[tuple[str, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            requests.append((self.path, self.headers.get("Cookie")))
            body = b"local fixture"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            pass

    target = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=target.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{target.server_port}/fixture", requests
    finally:
        target.shutdown()
        target.server_close()
        thread.join(timeout=2)


def _wait_for_pending(client: httpx.Client) -> dict[str, Any]:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        response = client.get("/approvals/pending")
        assert response.status_code == 200
        pending = response.json()["pending"]
        if pending is not None:
            return pending
        time.sleep(0.02)
    pytest.fail("planned HTTP permission was not shown in the UI")


def _wait_until_terminal(client: httpx.Client, run_id: str) -> dict[str, Any]:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        snapshot = client.get(f"/runs/{run_id}").json()
        if snapshot["is_terminal"]:
            return snapshot
        time.sleep(0.02)
    pytest.fail("approved local run did not finish")


@pytest.mark.parametrize(
    ("approved", "with_session"), [(True, False), (False, False), (True, True)]
)
def test_ui_approval_controls_target_get(
    tmp_path: Path, target_server, approved: bool, with_session: bool
) -> None:
    target, observed = target_server
    broker = LocalApprovalBroker(timeout_s=10)
    config = HarnessConfig(
        log_dir=tmp_path,
        capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=(target.split("/")[2],)),
    )
    manager = Harness(
        config, model=_ApprovedGetModel(target, with_session=with_session)
    ).create_manager(
        out_dir=tmp_path,
        max_concurrent_runs=1,
        permission_reviewer=broker.review,
    )
    run_id = f"{'approved' if approved else 'denied'}_get{'_cookie' if with_session else ''}"
    try:
        with (
            LocalRunServer(manager, ServerConfig(), approval_broker=broker) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5) as client,
        ):
            payload = {
                "run_id": run_id,
                "objective": "Read one local fixture",
                "scope": {"target_urls": [target]},
                "constraints": {"max_rounds": 2, "max_concurrency": 1},
                "background": True,
            }
            if with_session:
                payload["auth"] = {"type": "phpsessid", "value": _SESSION_VALUE}
            started = client.post("/runs", json=payload)
            assert started.status_code == 201
            assert _SESSION_VALUE not in started.text
            pending = _wait_for_pending(client)
            assert observed == []
            assert pending["run_id"] == run_id
            assert _SESSION_VALUE not in json.dumps(pending)
            assert pending["requests"] == [
                {
                    "tool": "http_request",
                    "method": "GET",
                    "url": target,
                    "max_calls": 1,
                }
            ]
            assert set(pending) == {"id", "run_id", "requests", "seconds_remaining"}
            assert 1 <= pending["seconds_remaining"] <= 10

            if approved:
                cross_site = client.post(
                    f"/approvals/{pending['id']}/decision",
                    json={"approved": True},
                    headers={"Origin": "http://outside.invalid"},
                )
                assert cross_site.status_code == 403
                current = client.get("/approvals/pending").json()["pending"]
                assert {key: current[key] for key in ("id", "run_id", "requests")} == {
                    key: pending[key] for key in ("id", "run_id", "requests")
                }
                assert 1 <= current["seconds_remaining"] <= pending["seconds_remaining"]
                assert observed == []

            settled = client.post(
                f"/approvals/{pending['id']}/decision",
                json={"approved": approved},
            )
            assert settled.status_code == 200
            assert settled.json() == {"id": pending["id"], "approved": approved}
            snapshot = _wait_until_terminal(client, run_id)
            assert client.get("/approvals/pending").json()["pending"] is None
            events = client.get(f"/runs/{run_id}/events?limit=100").json()["events"]
            decisions = [event for event in events if event["event"] == "permission_decision"]
            assert len(decisions) == 1
            assert decisions[0]["data"]["approved"] is approved
            assert _SESSION_VALUE not in json.dumps(events)
            if approved:
                expected_cookie = f"PHPSESSID={_SESSION_VALUE}" if with_session else None
                assert observed == [("/fixture", expected_cookie)]
                assert snapshot["stop_reason"] != "permission_denied"
                if with_session:
                    assert _SESSION_VALUE not in client.get(f"/runs/{run_id}/result").text
            else:
                assert observed == []
                assert snapshot["stop_reason"] == "permission_denied"
    finally:
        broker.close()
        manager.shutdown(wait=True)


def test_ui_approval_timeout_is_distinct_from_explicit_rejection(
    tmp_path: Path, target_server
) -> None:
    target, observed = target_server
    broker = LocalApprovalBroker(timeout_s=1)
    config = HarnessConfig(
        log_dir=tmp_path,
        capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=(target.split("/")[2],)),
    )
    manager = Harness(config, model=_ApprovedGetModel(target)).create_manager(
        out_dir=tmp_path,
        max_concurrent_runs=1,
        permission_reviewer=broker.review,
    )
    try:
        with (
            LocalRunServer(manager, ServerConfig(), approval_broker=broker) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5) as client,
        ):
            started = client.post("/runs", json={
                "run_id": "approval_timeout",
                "objective": "Read one local fixture",
                "scope": {"target_urls": [target]},
                "constraints": {"max_rounds": 2, "max_concurrency": 1},
                "background": True,
            })
            assert started.status_code == 201
            pending = _wait_for_pending(client)
            assert pending["seconds_remaining"] == 1
            snapshot = _wait_until_terminal(client, "approval_timeout")
            assert observed == []
            assert snapshot["stop_reason"] == "permission_denied"
            assert snapshot["error"] == "reviewer_timeout"
            events = client.get("/runs/approval_timeout/events?limit=100").json()["events"]
            decisions = [event for event in events if event["event"] == "permission_decision"]
            assert decisions[0]["data"]["reason_code"] == "reviewer_timeout"
            result = client.get("/runs/approval_timeout/result").json()
            assert result["error"] == "reviewer_timeout"
    finally:
        broker.close()
        manager.shutdown(wait=True)


def test_cancelling_run_rejects_pending_approval_without_target_get(
    tmp_path: Path, target_server
) -> None:
    target, observed = target_server
    broker = LocalApprovalBroker(timeout_s=10)
    config = HarnessConfig(
        log_dir=tmp_path,
        capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=(target.split("/")[2],)),
    )
    manager = Harness(config, model=_ApprovedGetModel(target)).create_manager(
        out_dir=tmp_path,
        max_concurrent_runs=1,
        permission_reviewer=broker.review,
    )
    run_id = "cancel_pending_get"
    try:
        with (
            LocalRunServer(manager, ServerConfig(), approval_broker=broker) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5) as client,
        ):
            started = client.post(
                "/runs",
                json={
                    "run_id": run_id,
                    "objective": "Read one local fixture",
                    "scope": {"target_urls": [target]},
                    "constraints": {"max_rounds": 2, "max_concurrency": 1},
                    "background": True,
                },
            )
            assert started.status_code == 201
            pending = _wait_for_pending(client)
            assert pending["run_id"] == run_id
            assert observed == []

            cancelled = client.post(f"/runs/{run_id}/cancel", json={"reason": "operator cancelled"})
            assert cancelled.status_code == 200
            snapshot = _wait_until_terminal(client, run_id)
            assert snapshot["status"] == "cancelled"
            assert client.get("/approvals/pending").json()["pending"] is None
            assert observed == []
    finally:
        broker.close()
        manager.shutdown(wait=True)
