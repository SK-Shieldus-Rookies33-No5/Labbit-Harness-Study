"""Local UI PHP session handoff stays scoped to one run and one origin."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.auth_contract import CapturedCookie
from base_harness.config import HarnessConfig, PolicyConfig, ToolLimits
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.server.session_capture import LocalSessionCaptureBroker
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.http import http_tools
from base_harness.tools.executor import ToolContext
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall

_AUTH_ID = "ui-phpsessid"
_SESSION_VALUE = "UiSessionOnly123456789"


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _tool_call(name: str, args: dict[str, Any]) -> ModelResponse:
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall("read", name, args),)),
        FinishReason.TOOL_CALLS,
    )


def test_registered_php_session_is_sent_only_on_explicit_matching_origin() -> None:
    observed: list[tuple[str, str | None]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie")
        observed.append((str(request.url), cookie))
        return httpx.Response(200, text=f"reflected {cookie}")

    auth = AuthContextStore()
    auth.register(
        _AUTH_ID,
        origin="https://service.example:8443",
        headers={"Cookie": f"PHPSESSID={_SESSION_VALUE}"},
    )
    store = TransactionStore()
    tools = {
        tool.name: tool
        for tool in http_tools(
            store,
            ToolLimits(),
            auth_store=auth,
            transport=httpx.MockTransport(respond),
        )
    }
    call = tools["http_request"].handler
    same = call(
        {"url": "https://service.example:8443/list", "auth_context_id": _AUTH_ID},
        ToolContext("run", "same"),
    )
    anonymous = call(
        {"url": "https://service.example:8443/list"}, ToolContext("run", "anon")
    )
    other = call(
        {"url": "https://service.example:8444/list", "auth_context_id": _AUTH_ID},
        ToolContext("run", "other"),
    )

    assert not same.is_error and not anonymous.is_error
    assert other.is_error
    assert observed == [
        ("https://service.example:8443/list", f"PHPSESSID={_SESSION_VALUE}"),
        ("https://service.example:8443/list", None),
    ]
    assert _SESSION_VALUE not in same.content
    assert _SESSION_VALUE not in json.dumps(store.records("run"))


class _CookieProbeModel:
    def __init__(self, target: str) -> None:
        self.target = target
        self.seen_messages: list[str] = []

    def complete(self, messages, _tools) -> ModelResponse:
        self.seen_messages.extend(message.content for message in messages)
        if "iterative exploration planner" in messages[0].content:
            payload = json.loads(messages[-1].content)
            if payload["round_index"] == 1:
                intent = {
                    "id": "baseline",
                    "intent": "Read the scoped target",
                    "task": "Request the page once",
                    "instructions": "Use the registered UI PHP session for the baseline GET",
                    "tools": ["http_request"],
                    "max_steps": 2,
                    "max_tool_calls": 1,
                    "target": self.target,
                }
                return _text(
                    json.dumps({"action": "continue", "summary": "Read", "intents": [intent]})
                )
            return _text(json.dumps({"action": "complete", "summary": "Done", "intents": []}))
        if messages[-1].role == "user":
            return _tool_call(
                "http_request", {"url": self.target, "auth_context_id": _AUTH_ID}
            )
        return _text("Baseline observed")


@pytest.fixture
def target_server():
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            cookie = self.headers.get("Cookie")
            seen.append(cookie)
            body = f"observed {cookie}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/list", seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _wait_until_terminal(client: httpx.Client, run_id: str) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        snapshot = client.get(f"/runs/{run_id}").json()
        if snapshot["is_terminal"]:
            return
        time.sleep(0.02)
    pytest.fail("local UI run did not finish")


def _start_run(client: httpx.Client, *, run_id: str, target: str, auth: bool) -> httpx.Response:
    payload: dict[str, Any] = {
        "run_id": run_id,
        "objective": "Read one local page",
        "scope": {"target_urls": [target]},
        "constraints": {"max_rounds": 2, "max_concurrency": 1},
        "background": True,
    }
    if auth:
        payload["auth"] = {"type": "phpsessid", "value": _SESSION_VALUE}
    return client.post("/runs", json=payload)


@pytest.mark.parametrize("use_http_proxy", [False, True])
def test_ui_php_session_is_one_run_only_and_never_persisted(
    tmp_path: Path, target_server, use_http_proxy: bool
) -> None:
    target, observed = target_server
    model = _CookieProbeModel(target)
    host = target.split("/")[2]
    config = HarnessConfig(
        log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=(host,)),
        capture_model_exchanges=False,
    )
    manager = Harness(config, model=model, use_http_proxy=use_http_proxy).create_manager(
        out_dir=tmp_path
    )
    try:
        with LocalRunServer(manager, ServerConfig()) as server, httpx.Client(
            base_url=server.url, trust_env=False, timeout=5
        ) as client:
            first = _start_run(client, run_id="ui_cookie_first", target=target, auth=True)
            assert first.status_code == 201
            assert _SESSION_VALUE not in first.text
            _wait_until_terminal(client, "ui_cookie_first")
            assert observed == [f"PHPSESSID={_SESSION_VALUE}"]

            second = _start_run(client, run_id="ui_cookie_second", target=target, auth=False)
            assert second.status_code == 201
            _wait_until_terminal(client, "ui_cookie_second")
            assert observed == [f"PHPSESSID={_SESSION_VALUE}"]

            for run_id in ("ui_cookie_first", "ui_cookie_second"):
                for suffix in ("", "/events", "/state", "/result", "/traffic"):
                    response = client.get(f"/runs/{run_id}{suffix}")
                    assert response.status_code == 200
                    assert _SESSION_VALUE not in response.text
                run_db = tmp_path / run_id / "run.sqlite3"
                assert run_db.is_file()
                for db_file in run_db.parent.glob("run.sqlite3*"):
                    assert _SESSION_VALUE.encode() not in db_file.read_bytes()
                with sqlite3.connect(f"file:{run_db}?mode=ro", uri=True) as db:
                    for table in ("public_events", "traffic_entries"):
                        rows = db.execute(f"SELECT * FROM {table}").fetchall()
                        assert _SESSION_VALUE not in repr(rows)
                        if table == "traffic_entries" and run_id == "ui_cookie_first":
                            assert rows
            assert all(_SESSION_VALUE not in item for item in model.seen_messages)
    finally:
        manager.shutdown(wait=True)


def test_ui_rejects_invalid_or_mixed_origin_sessions_without_echoing_value(
    tmp_path: Path, target_server
) -> None:
    target, _observed = target_server
    first_host = target.split("/")[2]
    second_host = "127.0.0.1:65534"
    config = HarnessConfig(
        log_dir=tmp_path,
        capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=(first_host, second_host)),
    )
    manager = Harness(config, model=_CookieProbeModel(target)).create_manager(out_dir=tmp_path)
    try:
        with LocalRunServer(manager, ServerConfig()) as server, httpx.Client(
            base_url=server.url, trust_env=False, timeout=5
        ) as client:
            common = {
                "objective": "Read one local page",
                "scope": {"target_urls": [target]},
                "background": True,
            }
            bad_value = client.post(
                "/runs",
                json={**common, "auth": {"type": "phpsessid", "value": "invalid\nsecret"}},
            )
            assert bad_value.status_code == 400
            assert bad_value.json()["error"]["code"] == "invalid_session"
            assert "invalid\nsecret" not in bad_value.text

            mixed_origin = client.post(
                "/runs",
                json={
                    **common,
                    "scope": {"target_urls": [target, f"http://{second_host}/list"]},
                    "auth": {"type": "phpsessid", "value": _SESSION_VALUE},
                },
            )
            assert mixed_origin.status_code == 400
            assert mixed_origin.json()["error"]["code"] == "invalid_session"
            assert _SESSION_VALUE not in mixed_origin.text
            assert client.get("/runs").json()["total"] == 0
    finally:
        manager.shutdown(wait=True)


def test_ui_capture_ticket_is_scoped_one_time_and_never_returns_cookie(
    tmp_path: Path, target_server
) -> None:
    target, observed = target_server
    host = target.split("/")[2]
    policy = PolicyConfig(allowed_hosts=(host, f"localhost:{host.rsplit(':', 1)[1]}"))

    def capture(
        url: str, confirmed: Event, cancelled: Event, opened: Event, timeout_s: float
    ) -> tuple[CapturedCookie, ...]:
        assert url == target
        opened.set()
        assert confirmed.wait(timeout_s)
        assert not cancelled.is_set()
        cookie_host = httpx.URL(target).host
        return (
            CapturedCookie(
                "sid", _SESSION_VALUE, cookie_host, "/", False, None,
                http_only=True,
            ),
            CapturedCookie(
                "csrf", "fixture-csrf-123", cookie_host, "/", False, None,
            ),
        )

    broker = LocalSessionCaptureBroker(capture_func=capture)
    manager = Harness(
        HarnessConfig(log_dir=tmp_path, policy=policy, capture_model_exchanges=False),
        model=_CookieProbeModel(target),
    ).create_manager(out_dir=tmp_path)
    try:
        with (
            LocalRunServer(
                manager, ServerConfig(), session_capture_broker=broker,
                session_capture_policy=policy,
            ) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5) as client,
        ):
            header = {"Origin": server.url}
            assert client.get("/providers").json()["session_capture_available"] is True
            assert client.post(
                "/session-captures", json={"url": target},
                headers={"Origin": "http://attacker.example"},
            ).status_code == 403
            assert client.post(
                "/session-captures", json={"url": "https://outside.example/list"},
                headers=header,
            ).status_code == 400
            created = client.post(
                "/session-captures", json={"url": target}, headers=header,
            )
            assert created.status_code == 201
            ticket = created.json()["capture_id"]
            assert _SESSION_VALUE not in created.text
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                status = client.get(f"/session-captures/{ticket}")
                if status.json()["status"] == "waiting":
                    break
                time.sleep(0.01)
            assert status.json()["status"] == "waiting"
            assert _SESSION_VALUE not in status.text
            confirmed = client.post(
                f"/session-captures/{ticket}/confirm", headers=header,
            )
            assert confirmed.status_code == 200
            while time.monotonic() < deadline:
                status = client.get(f"/session-captures/{ticket}")
                if status.json()["status"] == "ready":
                    break
                time.sleep(0.01)
            assert status.json()["status"] == "ready"

            payload = {
                "objective": "Read one local page",
                "scope": {"target_urls": [target]},
                "constraints": {"max_rounds": 2, "max_concurrency": 1},
                "background": True,
                "auth": {"type": "capture_ticket", "id": ticket},
            }
            other_host = f"localhost:{host.rsplit(':', 1)[1]}"
            wrong_origin = client.post(
                "/runs", json={
                    **payload,
                    "scope": {"target_urls": [target.replace(host, other_host)]},
                }, headers=header,
            )
            assert wrong_origin.status_code == 409
            assert _SESSION_VALUE not in wrong_origin.text
            assert client.get(f"/session-captures/{ticket}").json()["status"] == "ready"

            started = client.post(
                "/runs", json={**payload, "run_id": "capture_first"}, headers=header,
            )
            assert started.status_code == 201
            assert _SESSION_VALUE not in started.text
            _wait_until_terminal(client, "capture_first")
            assert len(observed) == 1
            assert "sid=" + _SESSION_VALUE in observed[0]
            assert "csrf=fixture-csrf-123" in observed[0]
            replay = client.post(
                "/runs", json={**payload, "run_id": "capture_replay"}, headers=header,
            )
            assert replay.status_code == 409
            assert client.get("/runs").json()["total"] == 1
            for suffix in ("", "/events", "/state", "/result"):
                assert _SESSION_VALUE not in client.get(f"/runs/capture_first{suffix}").text
    finally:
        manager.shutdown(wait=True)
