"""Tests for local HTTP API, SSE streaming, bounds, path defense, and manager ownership."""

from __future__ import annotations

import csv
import hashlib
import http.client
import io
import json
import socket
import threading
import time
import zipfile
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.engine import RunManager
from base_harness.errors import EngineError
from base_harness.model import ScriptedClient
from base_harness.report.exporter import DefaultRunExporter
from base_harness.server import MASK, LocalRunServer, ServerConfig, ServerError
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EngineEvent,
    EngineRunResult,
    EngineStopReason,
    EventPage,
    EvidenceSnapshot,
    ExplorationState,
    ExportArtifact,
    ExportFormat,
    Finding,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RevalidationStatus,
    RunLifecycleStatus,
    RunSnapshot,
    ToolCall,
    ToolSpec,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)


def _text(value: str) -> ModelResponse:
    return ModelResponse(Message("assistant", value), FinishReason.STOP)


def _calls(*items: tuple[str, str, dict[str, Any]]) -> ModelResponse:
    return ModelResponse(
        Message(
            "assistant",
            tool_calls=tuple(ToolCall(cid, name, args) for cid, name, args in items),
        ),
        FinishReason.TOOL_CALLS,
    )


def _decision_json(action: str, summary: str, intents: list[dict[str, Any]] | None = None):
    return _text(json.dumps({"action": action, "summary": summary, "intents": intents or []}))


def _intent_dict(
    intent_id: str,
    *,
    tools: list[str] | None = None,
    target: str = "http://127.0.0.1:18081/items",
) -> dict[str, Any]:
    return {
        "id": intent_id,
        "intent": f"Explore {intent_id}",
        "task": f"Inspect {intent_id}",
        "instructions": "Inspect target safely",
        "tools": ["http_request", "report_finding"] if tools is None else tools,
        "max_steps": 4,
        "max_tool_calls": 4,
        "target": target,
    }


class _CallableModel:
    def __init__(self, fn) -> None:
        self._fn = fn
        self._lock = threading.Lock()
        self._count = 0

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        with self._lock:
            self._count += 1
            idx = self._count
        return self._fn(idx, messages, tools)


def _make_http_harness(tmp_path: Path, model: Any) -> Harness:
    def transport_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "sid=super-secret-cookie; HttpOnly"},
            json={"token": "secret-body-token", "status": "ok"},
        )

    config = HarnessConfig(
        log_dir=tmp_path,
        capture_model_exchanges=False,
        policy=PolicyConfig(allowed_hosts=("127.0.0.1:18081",)),
    )
    store = TransactionStore()
    tools = default_tools(store, config.tools, transport=httpx.MockTransport(transport_handler))
    return Harness(config, model=model, tools=tools, store=store)


def _finding_flow_model():
    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                return _decision_json("continue", "Run HTTP probe", [_intent_dict("probe_1")])
            return _decision_json("complete", "Completed")

        last = messages[-1]
        if last.role == "user":
            return _calls(
                (
                    "tx_1",
                    "http_request",
                    {
                        "url": "http://127.0.0.1:18081/items?api_key=leak-query-key",
                        "headers": {"Authorization": "Bearer super-secret-jwt"},
                    },
                )
            )
        if last.role == "tool" and last.tool_call_id == "tx_1":
            return _calls(
                (
                    "rep_1",
                    "report_finding",
                    {
                        "check": "headers",
                        "verdict": "FAIL",
                        "title": '=HYPERLINK("http://evil","pwn")',
                        "target": "http://127.0.0.1:18081/items?api_key=leak-query-key",
                        "rationale": "Authorization: Bearer super-secret-jwt leaked",
                        "evidence": [
                            {
                                "call_id": "tx_1",
                                "note": "observed response",
                                "field": "/response/body/text",
                                "quote": "ok",
                            }
                        ],
                    },
                )
            )
        return _text("reported finding")

    return _CallableModel(model_fn)


def _parse_sse_frames(raw_text: str) -> list[dict[str, str]]:
    frames: list[dict[str, str]] = []
    for block in raw_text.replace("\r\n", "\n").split("\n\n"):
        lines = [line for line in block.splitlines() if line and not line.startswith(":")]
        if not lines:
            continue
        frame: dict[str, str] = {}
        data_lines: list[str] = []
        for line in lines:
            key, _, val = line.partition(":")
            val = val.lstrip(" ")
            if key == "data":
                data_lines.append(val)
            else:
                frame[key] = val
        if data_lines:
            frame["data"] = "\n".join(data_lines)
        frames.append(frame)
    return frames


def test_local_ui_and_browser_request_origin_boundary(tmp_path: Path):
    harness = _make_http_harness(tmp_path, _finding_flow_model())
    manager = harness.create_manager()
    try:
        with LocalRunServer(manager, ServerConfig()) as server, httpx.Client(
            base_url=server.url, trust_env=False, timeout=5.0
        ) as client:
            ui = client.get("/ui")
            assert ui.status_code == 200
            assert "text/html" in ui.headers["content-type"]
            assert "Content-Security-Policy" in ui.headers
            assert client.get("/providers").json()["session_capture_available"] is False
            assert "img-src 'self'" in ui.headers["Content-Security-Policy"]
            assert '<header class="hero"><img src="labbit-logo.png"' in ui.text
            assert '<h1>INPUT</h1>' not in ui.text
            for image_name in ("labbit-logo.png", "labbit-mascot.png"):
                assert f'src="{image_name}"' in ui.text
                image = client.get(f"/{image_name}")
                assert image.status_code == 200
                assert image.headers["content-type"] == "image/png"
                assert image.content.startswith(b"\x89PNG\r\n\x1a\n")
            assert "objective" in ui.text
            assert 'id="phpsessid" type="password"' in ui.text
            assert 'id="scan-mode"' in ui.text
            assert 'id="mode-state"' in ui.text
            assert 'id="xss-browser" type="checkbox"' in ui.text
            assert 'id="xss-static-paths"' in ui.text
            assert 'id="xss-versioned-fonts"' in ui.text
            assert 'id="xss-external-origins"' in ui.text
            assert 'goal_kind: "xss_execution"' in ui.text
            assert 'xss_repeat_safe_get: "confirmed"' in ui.text
            assert 'id="steps" type="number" min="1" max="200" step="1" value="160"' in ui.text
            assert 'id="intents" type="number" min="1" max="50" step="1" value="32"' in ui.text
            assert 'readNumber("steps", 1, 200, "총 단계 예산")' in ui.text
            assert (
                'constraints: { max_rounds, max_total_intents, max_total_steps, '
                'max_total_tool_calls }'
            ) in ui.text
            assert client.get("/ui", headers={"Host": "attacker.example"}).status_code == 403
            assert client.post(
                "/runs",
                json={"objective": "check"},
                headers={"Origin": "http://attacker.example"},
            ).status_code == 403
            assert client.post(
                "/runs",
                json={"objective": "check"},
                headers={"Sec-Fetch-Site": "cross-site"},
            ).status_code == 403
            before = len(client.get("/runs").json()["runs"])
            for metadata in (
                {"goal_kind": "xss_execution"},
                {"goal_kind": "xss_execution", "xss_browser": "enabled"},
            ):
                rejected = client.post(
                    "/runs",
                    json={"objective": "Confirm XSS execution", "metadata": metadata,
                          "background": True},
                )
                assert rejected.status_code == 400
                assert rejected.json()["error"]["code"] == "xss_browser_required"
            assert len(client.get("/runs").json()["runs"]) == before
            session_payload = {
                "objective": "check",
                "scope": {"target_urls": ["http://127.0.0.1:18081/items"]},
                "auth": {"type": "phpsessid", "value": "test-session-123"},
            }
            blocked = client.post(
                "/runs",
                json=session_payload,
                headers={"Origin": "http://attacker.example"},
            )
            assert blocked.status_code == 403
            assert "test-session-123" not in blocked.text
            invalid = client.post(
                "/runs",
                json={
                    **session_payload,
                    "auth": {"type": "phpsessid", "value": "PHPSESSID=test-session-123"},
                },
            )
            assert invalid.status_code == 400
            assert invalid.json()["error"]["code"] == "invalid_session"
            assert "test-session-123" not in invalid.text
            mixed = client.post(
                "/runs",
                json={
                    **session_payload,
                    "scope": {
                        "target_urls": [
                            "http://127.0.0.1:18081/items",
                            "http://localhost:18081/items",
                        ]
                    },
                },
            )
            assert mixed.status_code == 400
            assert mixed.json()["error"]["code"] == "invalid_session"
            assert "test-session-123" not in mixed.text
            missing_target = client.post(
                "/runs",
                json={**session_payload, "scope": {"target_urls": []}},
            )
            assert missing_target.status_code == 400
            assert missing_target.json()["error"]["code"] == "invalid_session"
            conflicting_id = client.post(
                "/runs",
                json={**session_payload, "metadata": {"auth_context_id": "other"}},
            )
            assert conflicting_id.status_code == 400
            assert conflicting_id.json()["error"]["code"] == "invalid_session"
    finally:
        manager.shutdown()


def test_server_full_lifecycle_events_artifacts_and_exports(tmp_path: Path):
    harness = _make_http_harness(tmp_path, _finding_flow_model())
    manager = harness.create_manager(exporter=DefaultRunExporter())
    try:
        with LocalRunServer(manager, ServerConfig()) as server:
            assert server.url.startswith("http://127.0.0.1:")
            with httpx.Client(base_url=server.url, trust_env=False, timeout=10.0) as client:
                start_resp = client.post(
                    "/runs",
                    json={
                        "run_id": "api_run_1",
                        "objective": "Check headers with token=obj-secret-val",
                        "scope": {
                            "allowed_hosts": ["127.0.0.1:18081"],
                            "target_urls": ["http://127.0.0.1:18081/items"],
                        },
                        "constraints": {
                            "max_rounds": 3,
                            "max_concurrency": 1,
                        },
                        "metadata": {"env": "local"},
                        "background": True,
                    },
                )
                assert start_resp.status_code == 201
                started_snap = start_resp.json()
                assert started_snap["run_id"] == "api_run_1"
                assert "out_dir" not in started_snap

                # Poll snapshot until terminal.
                deadline = time.monotonic() + 10.0
                snap_data = started_snap
                while not snap_data["is_terminal"]:
                    assert time.monotonic() < deadline
                    time.sleep(0.02)
                    snap_resp = client.get("/runs/api_run_1")
                    assert snap_resp.status_code == 200
                    snap_data = snap_resp.json()
                assert snap_data["status"] == "completed"

                # List runs & status filter.
                list_resp = client.get("/runs")
                assert list_resp.status_code == 200
                assert list_resp.json()["total"] == 1
                assert client.get("/runs?status=completed").json()["total"] == 1
                assert client.get("/runs?status=failed").json()["total"] == 0

                # Result & state endpoints mask secrets and omit raw filesystem paths.
                res_resp = client.get("/runs/api_run_1/result")
                assert res_resp.status_code == 200
                assert client.get("/runs/api_run_1/results").status_code == 200
                res_text = res_resp.text
                assert "super-secret-jwt" not in res_text
                assert "super-secret-cookie" not in res_text
                assert "leak-query-key" not in res_text
                assert "obj-secret-val" not in res_text
                assert str(tmp_path) not in res_text

                state_resp = client.get("/runs/api_run_1/state")
                assert state_resp.status_code == 200
                assert state_resp.json()["run_id"] == "api_run_1"

                # Artifacts endpoint exposes safe metadata without host paths or raw logs.
                art_resp = client.get("/runs/api_run_1/artifacts")
                assert art_resp.status_code == 200
                art_doc = art_resp.json()
                assert "out_dir" not in art_doc
                assert "events_path" not in art_doc
                assert "log_path" not in json.dumps(art_doc)
                assert "transactions_path" not in json.dumps(art_doc)
                assert str(tmp_path) not in art_resp.text
                assert set(art_doc["available_export_formats"]) >= {
                    "csv",
                    "evidence_zip",
                    "json",
                    "markdown",
                }

                # Paginated events with cursor and intent filter.
                collected = []
                cursor = 0
                while True:
                    ev_resp = client.get(
                        "/runs/api_run_1/events", params={"after_seq": cursor, "limit": 2}
                    )
                    assert ev_resp.status_code == 200
                    page = ev_resp.json()
                    collected.extend(page["events"])
                    if not page["has_more"]:
                        break
                    cursor = page["next_cursor"]
                assert [e["seq"] for e in collected] == list(range(1, len(collected) + 1))
                assert all("super-secret-jwt" not in json.dumps(e) for e in collected)

                filtered = client.get("/runs/api_run_1/events", params={"intent_id": "probe_1"})
                assert filtered.status_code == 200
                assert filtered.json()["events"]
                assert all(e["intent_id"] == "probe_1" for e in filtered.json()["events"])

                # Export endpoints: CSV, Evidence ZIP, JSON, Markdown.
                csv_resp = client.get("/runs/api_run_1/exports/csv")
                assert csv_resp.status_code == 200
                assert csv_resp.headers["content-type"].startswith("text/csv")
                csv_rows = list(csv.reader(io.StringIO(csv_resp.text)))
                assert len(csv_rows) == 2
                assert "'=" in csv_resp.text
                assert "super-secret-jwt" not in csv_resp.text
                assert "leak-query-key" not in csv_resp.text

                zip_resp = client.get("/runs/api_run_1/exports/evidence_zip")
                assert zip_resp.status_code == 200
                assert zip_resp.headers["content-type"] == "application/zip"
                with zipfile.ZipFile(io.BytesIO(zip_resp.content), mode="r") as zf:
                    assert "manifest.json" in zf.namelist()
                    assert "vulnerabilities.csv" in zf.namelist()
                    zip_dump = zf.read("vulnerabilities.json").decode("utf-8")
                    assert "super-secret-jwt" not in zip_dump
                    assert "leak-query-key" not in zip_dump

                json_exp = client.get("/runs/api_run_1/exports/json")
                assert json_exp.status_code == 200
                assert str(tmp_path) not in json_exp.text
                assert "events_path" not in json_exp.json()
                assert "super-secret-jwt" not in json_exp.text

                md_exp = client.get("/runs/api_run_1/export", params={"format": "markdown"})
                assert md_exp.status_code == 200
                assert "super-secret-jwt" not in md_exp.text

                post_exp = client.post("/runs/api_run_1/exports", json={"format": "csv"})
                assert post_exp.status_code == 200
    finally:
        manager.shutdown()


def test_sse_streaming_cursor_resume_terminal_finish_timeout_and_disconnect_cleanup(
    tmp_path: Path,
):
    gate_started = threading.Event()
    gate_release = threading.Event()

    def slow_tool(_args: dict[str, Any], _ctx) -> str:
        gate_started.set()
        gate_release.wait(timeout=5.0)
        return "done"

    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                return _decision_json(
                    "continue",
                    "Run slow probe",
                    [_intent_dict("slow_1", tools=["slow"])],
                )
            return _decision_json("complete", "done")
        if messages[-1].role == "user":
            return _calls(("c1", "slow", {}))
        return _text("worker ok")

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableModel(model_fn),
        tools=[ToolSpec("slow", "Slow tool", {"type": "object"}, slow_tool)],
    )
    manager = harness.create_manager()
    try:
        cfg = ServerConfig(
            max_concurrent_streams=1,
            max_stream_duration_s=1.5,
            stream_poll_interval_s=0.02,
            stream_heartbeat_interval_s=0.1,
        )
        with (
            LocalRunServer(manager, cfg) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5.0) as client,
        ):
            resp = client.post(
                "/runs",
                json={"run_id": "sse_run", "objective": "SSE test", "background": True},
            )
            assert resp.status_code == 201
            assert gate_started.wait(timeout=3.0)

            # Test raw socket mid-stream disconnect cleanup & concurrent stream limit (429).
            conn = http.client.HTTPConnection(server.host, server.port, timeout=3.0)
            conn.request("GET", "/runs/sse_run/events/stream?after_seq=0")
            raw_resp = conn.getresponse()
            assert raw_resp.status == 200
            assert "text/event-stream" in raw_resp.getheader("Content-Type", "")
            first_chunk = raw_resp.read1(512).decode("utf-8", errors="replace")
            assert "event:" in first_chunk

            # While stream 1 is active, max_concurrent_streams=1 rejects stream 2 with 429.
            busy_resp = client.get("/runs/sse_run/events/stream")
            assert busy_resp.status_code == 429
            assert busy_resp.json()["error"]["code"] == "too_many_streams"

            # Close client response & socket mid-stream and verify slot is released cleanly.
            raw_resp.close()
            conn.close()
            time.sleep(0.15)

            # Release the slow worker and resume from seq=1 via Last-Event-ID.
            gate_release.set()
            resumed = client.get(
                "/runs/sse_run/events/stream",
                headers={"Last-Event-ID": "1"},
            )
            assert resumed.status_code == 200
            frames = _parse_sse_frames(resumed.text)
            event_seqs = [
                int(f["id"])
                for f in frames
                if f.get("event") not in {"stream_end", "stream_timeout"}
            ]
            assert event_seqs
            assert min(event_seqs) > 1
            assert frames[-1]["event"] == "stream_end"
            end_data = json.loads(frames[-1]["data"])
            assert end_data["status"] == "completed"
            assert end_data["reason"] == "terminal"

            # Test max_stream_duration_s timeout when a run does not finish in time.
            short_cfg = ServerConfig(
                max_concurrent_streams=2,
                max_stream_duration_s=0.12,
                stream_poll_interval_s=0.02,
            )
            gate_started.clear()
            gate_release.clear()
            with LocalRunServer(manager, short_cfg) as timeout_srv:
                with httpx.Client(
                    base_url=timeout_srv.url, trust_env=False, timeout=3.0
                ) as tclient:
                    r2 = tclient.post(
                        "/runs",
                        json={"run_id": "sse_timeout_run", "objective": "Timeout test"},
                    )
                    assert r2.status_code == 201
                    assert gate_started.wait(timeout=3.0)
                    tout = tclient.get("/runs/sse_timeout_run/events?stream=true")
                    assert tout.status_code == 200
                    t_frames = _parse_sse_frames(tout.text)
                    assert t_frames[-1]["event"] == "stream_timeout"
                    assert json.loads(t_frames[-1]["data"])["reason"] == (
                        "max_stream_duration_reached"
                    )
                gate_release.set()
                manager.wait("sse_timeout_run", timeout_s=5.0)
    finally:
        gate_release.set()
        manager.shutdown()


def test_cancel_via_http_and_concurrent_run_isolation(tmp_path: Path):
    first_started = threading.Event()
    release_tool = threading.Event()

    def blocking_tool(_args: dict[str, Any], ctx) -> str:
        first_started.set()
        release_tool.wait(timeout=5.0)
        return f"ran:{ctx.run_id}"

    def model_fn(_idx: int, messages: Sequence[Message], _tools):
        if "iterative exploration planner" in messages[0].content:
            state = json.loads(messages[-1].content)
            if state["round_index"] == 1:
                return _decision_json(
                    "continue",
                    "Schedule two steps",
                    [
                        _intent_dict("step_1", tools=["block"]),
                        _intent_dict("step_2", tools=["block"]),
                    ],
                )
            return _decision_json("complete", "done")
        if messages[-1].role == "user":
            return _calls(("c1", "block", {}))
        return _text("done")

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableModel(model_fn),
        tools=[ToolSpec("block", "Blocking tool", {"type": "object"}, blocking_tool)],
    )
    manager = harness.create_manager(max_concurrent_runs=2, exporter=DefaultRunExporter())
    try:
        with (
            LocalRunServer(manager) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=10.0) as client,
        ):
            assert (
                client.post(
                    "/runs",
                    json={
                        "run_id": "iso_cancel",
                        "objective": "Cancel test",
                        "constraints": {"max_concurrency": 1},
                    },
                ).status_code
                == 201
            )
            assert first_started.wait(timeout=3.0)

            # While iso_cancel is waiting, start an independent second run.
            assert (
                client.post(
                    "/runs",
                    json={"run_id": "iso_other", "objective": "Second isolated run"},
                ).status_code
                == 201
            )

            # Unfinished result returns 409 Conflict.
            assert client.get("/runs/iso_cancel/result").status_code == 409

            cancel_resp = client.post(
                "/runs/iso_cancel/cancel", json={"reason": "cancelled via api"}
            )
            assert cancel_resp.status_code == 200
            assert cancel_resp.json()["status"] in {"cancel_requested", "cancelled"}

            release_tool.set()
            snap_cancel = manager.wait("iso_cancel", timeout_s=5.0)
            snap_other = manager.wait("iso_other", timeout_s=5.0)
            assert snap_cancel.status is RunLifecycleStatus.CANCELLED
            assert snap_other.status is RunLifecycleStatus.COMPLETED

            # The second run settles normally, but has no objective evidence criteria.
            for run_id, outcome in (("iso_cancel", "cancelled"), ("iso_other", "incomplete")):
                response = client.get(f"/runs/{run_id}/events")
                assert response.status_code == 200
                events = response.json()["events"]
                assert (run_id, outcome) in {
                    (e["run_id"], e["data"]["objective_outcome"])
                    for e in events
                    if e["event"] == "engine_run_finished"
                }
                assert all(e["run_id"] == run_id for e in events)
    finally:
        release_tool.set()
        manager.shutdown()


def test_negative_requests_bounds_loopback_and_path_defense(tmp_path: Path):
    # Loopback enforcement on ServerConfig.
    with pytest.raises(ValueError, match="non-loopback"):
        ServerConfig(host="0.0.0.0")
    with pytest.raises(ValueError, match="non-loopback"):
        ServerConfig(host="192.168.1.25")
    assert ServerConfig(host="127.0.0.1").host == "127.0.0.1"
    assert ServerConfig(host="::1").host == "::1"
    assert ServerConfig(host="localhost").host == "localhost"
    assert ServerConfig(host="0.0.0.0", allow_non_loopback=True).allow_non_loopback

    decision = json.dumps({"action": "complete", "summary": "done", "intents": []})
    harness = Harness(
        HarnessConfig(
            log_dir=tmp_path,
            policy=PolicyConfig(
                allowed_hosts=("127.0.0.1:18081",),
                allowed_paths=(str(tmp_path / "allowed"),),
            ),
        ),
        model=ScriptedClient([ModelResponse(Message("assistant", decision), FinishReason.STOP)]),
        tools=[],
    )
    manager = harness.create_manager(exporter=DefaultRunExporter())
    try:
        cfg = ServerConfig(max_request_body_bytes=256, max_concurrent_connections=4)
        with (
            LocalRunServer(manager, cfg) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=5.0) as client,
        ):
            # Wrong Content-Type -> 415.
            assert (
                client.post(
                    "/runs",
                    content=b'{"objective":"x"}',
                    headers={"Content-Type": "text/plain"},
                ).status_code
                == 415
            )

            # Oversized body -> 413.
            oversized = json.dumps({"objective": "A" * 512})
            assert (
                client.post(
                    "/runs",
                    content=oversized,
                    headers={"Content-Type": "application/json"},
                ).status_code
                == 413
            )

            # Malformed JSON & duplicate keys -> 400.
            assert (
                client.post(
                    "/runs",
                    content="{bad json",
                    headers={"Content-Type": "application/json"},
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/runs",
                    content='{"objective":"a","objective":"b"}',
                    headers={"Content-Type": "application/json"},
                ).status_code
                == 400
            )

            # Unknown fields / out_dir injection / strict type errors -> 400.
            assert (
                client.post(
                    "/runs",
                    json={"objective": "test", "out_dir": "/tmp/evil"},
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/runs",
                    json={"objective": "test", "constraints": {"max_rounds": True}},
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/runs",
                    json={"objective": "test", "scope": {"allowed_hosts": ["*.127.0.0.1"]}},
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/runs",
                    json={
                        "objective": "test",
                        "scope": {"allowed_paths": ["../escape"]},
                    },
                ).status_code
                == 400
            )

            # Synchronous runs (background=False) are rejected over HTTP.
            sync_resp = client.post(
                "/runs",
                json={"objective": "sync", "background": False},
            )
            assert sync_resp.status_code == 400
            assert sync_resp.json()["error"]["code"] == "sync_run_not_supported"

            # Scope widening is rejected by RunManager engine factory with FAILED/PLANNER_ERROR.
            widen_resp = client.post(
                "/runs",
                json={
                    "run_id": "widen_1",
                    "objective": "widen",
                    "scope": {"allowed_hosts": ["evil.example.com"]},
                },
            )
            assert widen_resp.status_code == 201
            widen_snap = manager.wait("widen_1", timeout_s=5.0)
            assert widen_snap.status is RunLifecycleStatus.FAILED
            assert widen_snap.stop_reason is EngineStopReason.PLANNER_ERROR
            assert "outside configured allowed_hosts" in widen_snap.error

            # Start valid run and check duplicate run_id -> 409, unknown -> 404.
            assert (
                client.post(
                    "/runs",
                    json={"run_id": "valid_1", "objective": "ok"},
                ).status_code
                == 201
            )
            manager.wait("valid_1", timeout_s=5.0)
            assert (
                client.post(
                    "/runs",
                    json={"run_id": "valid_1", "objective": "dup"},
                ).status_code
                == 409
            )
            assert client.get("/runs/does_not_exist").status_code == 404

            # Arbitrary path read & traversal attempts rejected.
            assert client.get("/runs/valid_1/artifacts?path=/etc/passwd").status_code == 400
            assert client.get("/runs/valid_1/exports/csv?file=/etc/passwd").status_code == 400
            assert client.get("/runs/valid_1/exports/invalid_fmt").status_code == 400

            # Encoded traversal in run_id rejected.
            conn = http.client.HTTPConnection(server.host, server.port, timeout=3.0)
            conn.request("GET", "/runs/..%2Fetc%2Fpasswd")
            assert conn.getresponse().status in {400, 403}
            conn.close()
    finally:
        manager.shutdown()


def test_tampered_export_path_and_secret_error_redaction_and_connection_bounds(tmp_path: Path):
    run_dir = tmp_path / "run_1"
    run_dir.mkdir()
    raw_log = run_dir / "engine.events.jsonl"
    raw_log.write_text('{"secret":"raw-event"}\n', encoding="utf-8")
    outside_secret = tmp_path / "outside.csv"
    outside_secret.write_text("secret\n", encoding="utf-8")
    bad_zip = run_dir / "evil.zip"
    with zipfile.ZipFile(bad_zip, mode="w") as zf:
        zf.writestr("../../escape.txt", b"boom")

    class _FakeManager:
        def __init__(self) -> None:
            self.export_path_override: Path = outside_secret
            self.export_format_override: ExportFormat = ExportFormat.CSV
            self.snap = RunSnapshot(
                run_id="r1",
                objective=ObjectiveSpec("fake"),
                status=RunLifecycleStatus.COMPLETED,
                stop_reason=EngineStopReason.PLANNER_COMPLETED,
                out_dir=str(run_dir),
            )
            self.res = EngineRunResult(
                run_id="r1",
                objective=ObjectiveSpec("fake"),
                status=RunLifecycleStatus.COMPLETED,
                stop_reason=EngineStopReason.PLANNER_COMPLETED,
                state=ExplorationState(run_id="r1"),
            )

        def start_run(self, spec, *, run_id=None, out_dir=None, background=False):
            raise EngineError(f"boom Bearer top-secret-token at {tmp_path}/secret.txt")

        def list_runs(self, *, status=None):
            return (self.snap,)

        def get_snapshot(self, run_id):
            if run_id != "r1":
                raise EngineError(f"unknown run_id: {run_id}")
            return self.snap

        def cancel_run(self, run_id, *, reason="cancelled"):
            return self.snap

        def get_events(self, run_id, *, after_seq=0, limit=None, intent_id=None):
            raise AssertionError("not used")

        def get_state(self, run_id):
            return self.res.state

        def get_result(self, run_id):
            return self.res

        def get_artifacts(self, run_id):
            return {"run_id": run_id, "reports": {}, "exports": [], "worker_artifacts": {}}

        def export_run(self, run_id, fmt):
            return ExportArtifact(fmt, str(self.export_path_override), "fake")

        def search_traffic(self, run_id, **filters):
            raise NotImplementedError("not configured")

        def update_report(self, run_id, **options):
            raise NotImplementedError("not configured")

        def revalidate_run(self, run_id, **options):
            raise NotImplementedError("not configured")

        def shutdown(self, *, wait=True):
            return None

    fake = _FakeManager()
    with (
        LocalRunServer(fake) as server,
        httpx.Client(base_url=server.url, trust_env=False, timeout=5.0) as client,
    ):
        # Secret and filesystem path redacted from error messages.
        err_resp = client.post("/runs", json={"objective": "trigger error"})
        assert err_resp.status_code == 400
        err_msg = err_resp.json()["error"]["message"]
        assert "top-secret-token" not in err_msg
        assert str(tmp_path) not in err_msg
        assert MASK in err_msg

        # Outside path rejected with 403.
        assert client.get("/runs/r1/exports/csv").status_code == 403

        # Raw event log path inside run_dir rejected with 403.
        fake.export_path_override = raw_log
        assert client.get("/runs/r1/exports/csv").status_code == 403

        # Symlink inside run_dir rejected with 403.
        symlink_csv = run_dir / "link.csv"
        symlink_csv.symlink_to(outside_secret)
        fake.export_path_override = symlink_csv
        assert client.get("/runs/r1/exports/csv").status_code == 403

        # ZIP with traversal member rejected with 403.
        fake.export_path_override = bad_zip
        assert client.get("/runs/r1/exports/evidence_zip").status_code == 403

    # Each server starts with all slots free. The idle request must be admitted
    # before the second connection tries to acquire a slot.
    for limit, expected in ((1, 503), (2, 200)):
        cfg = ServerConfig(max_concurrent_connections=limit, request_timeout_s=5.0)
        with (
            LocalRunServer(fake, cfg) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=2.0) as client,
            socket.create_connection((server.host, server.port), timeout=2.0) as raw_sock,
        ):
            raw_sock.sendall(b"GET /runs HTTP/1.1\r\n")
            httpd = server._httpd
            assert httpd is not None
            deadline = time.monotonic() + 2.0
            while True:
                with httpd._active_lock:
                    admitted = len(httpd._active_threads) == 1
                if admitted:
                    break
                assert time.monotonic() < deadline, "idle request did not acquire a slot"
                time.sleep(0.005)
            response = client.get("/runs")
            assert response.status_code == expected
            if limit == 1:
                assert response.json()["error"]["code"] == "too_many_connections"


def test_ownership_and_shutdown_semantics(tmp_path: Path):
    decision = json.dumps({"action": "complete", "summary": "done", "intents": []})
    harness = Harness(
        HarnessConfig(log_dir=tmp_path),
        model=ScriptedClient(
            [
                ModelResponse(Message("assistant", decision), FinishReason.STOP),
                ModelResponse(Message("assistant", decision), FinishReason.STOP),
            ]
        ),
        tools=[],
    )

    # Default owns_manager=False: server.close() leaves manager active.
    caller_mgr = harness.create_manager()
    try:
        srv = LocalRunServer(caller_mgr)
        srv.start()
        with pytest.raises(ServerError, match="already running"):
            srv.start()
        srv.close()
        srv.close()  # idempotent
        with pytest.raises(ServerError, match="shut down"):
            srv.start()
        snap = caller_mgr.start_run("After server close", run_id="still_alive")
        assert snap.status is RunLifecycleStatus.COMPLETED
    finally:
        caller_mgr.shutdown()

    # owns_manager=True: server.close() shuts down manager too.
    owned_mgr = harness.create_manager()
    with LocalRunServer(owned_mgr, owns_manager=True) as owned_srv:
        assert owned_srv.is_running
    with pytest.raises(EngineError, match="shut down"):
        owned_mgr.start_run("Should fail after owned shutdown")


def test_traffic_report_and_revalidation_endpoints(tmp_path: Path):
    seen_filters: list[tuple[str, dict[str, Any]]] = []
    seen_report_opts: list[dict[str, Any]] = []
    seen_reval_opts: list[dict[str, Any]] = []
    block_entered = threading.Event()
    block_release = threading.Event()

    class _Engine:
        def run(self, spec: ObjectiveSpec, *, run_id: str, **kwargs):
            if run_id == "active_run":
                block_entered.set()
                assert block_release.wait(timeout=5.0)
            finding = Finding(
                "headers", Verdict.FAIL, "Missing CSP", "http://127.0.0.1/", "missing"
            )
            vuln = VulnerabilityRecord(
                vulnerability_id="v1",
                run_id=run_id,
                intent_id="i1",
                worker_run_id="w1",
                finding=finding,
                status=VulnerabilityStatus.OPEN,
                revalidation_status=RevalidationStatus.NOT_RUN,
            )
            return EngineRunResult(
                run_id=run_id,
                objective=spec,
                status=RunLifecycleStatus.COMPLETED,
                stop_reason=EngineStopReason.PLANNER_COMPLETED,
                state=ExplorationState(run_id=run_id, findings=(finding,)),
                vulnerabilities=(vuln,),
            )

    def search_traffic(run_id: str, run_dir: Path, **filters: Any):
        seen_filters.append((run_id, dict(filters)))
        if filters.get("intent_id") == "cross_run_leak":
            return [{"run_id": "foreign_run", "transaction_id": "tx_bad"}]
        return [
            {
                "run_id": run_id,
                "intent_id": "i1",
                "worker_run_id": "w1",
                "transaction_id": "tx1",
                "source": "tool",
                "record": {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1/?token=secret-query-val",
                        "headers": [{"name": "Authorization", "value": "Bearer secret-jwt"}],
                    },
                    "response": {"status": 200, "headers": [], "body": {"text": "ok"}},
                },
            }
        ]

    def update_report(result: EngineRunResult, run_dir: Path, **options: Any) -> EngineRunResult:
        seen_report_opts.append(dict(options))
        snap = EvidenceSnapshot(
            snapshot_id="snap-bound-1",
            run_id=result.run_id,
            intent_id="i1",
            worker_run_id="w1",
            call_id="tx1",
            transaction_id="tx1",
            finding_check="headers",
            finding_target="http://127.0.0.1/",
        )
        updated_vuln = replace(result.vulnerabilities[0], snapshot_ids=("snap-bound-1",))
        return replace(
            result,
            vulnerabilities=(updated_vuln,),
            evidence_snapshots=(*result.evidence_snapshots, snap),
        )

    def revalidate(result: EngineRunResult, run_dir: Path, **options: Any) -> EngineRunResult:
        seen_reval_opts.append(dict(options))
        updated_vuln = replace(
            result.vulnerabilities[0], revalidation_status=RevalidationStatus.CONFIRMED
        )
        return replace(result, vulnerabilities=(updated_vuln,))

    # Unconfigured callbacks return 501.
    plain_mgr = RunManager(lambda *_: _Engine(), out_dir=tmp_path / "plain")
    try:
        plain_mgr.run("ok", run_id="p1")
        with (
            LocalRunServer(plain_mgr) as srv,
            httpx.Client(base_url=srv.url, trust_env=False, timeout=5.0) as client,
        ):
            assert client.get("/runs/p1/traffic").status_code == 501
            assert client.post("/runs/p1/report").status_code == 501
            assert client.post("/runs/p1/revalidate").status_code == 501
    finally:
        plain_mgr.shutdown()

    # Wired RunManager callbacks.
    mgr = RunManager(
        lambda *_: _Engine(),
        out_dir=tmp_path / "wired",
        max_concurrent_runs=2,
        search_traffic=search_traffic,
        update_report=update_report,
        revalidate=revalidate,
        exporter=DefaultRunExporter(),
    )
    try:
        mgr.run("settled", run_id="done_run")
        # Capture the boundary before any post-run operation; prior lifecycle
        # events are not part of the four notifications under test.
        settled_events = mgr.get_events("done_run")
        assert settled_events.events[-1].event == "engine_run_finished"
        settled_cursor = settled_events.next_cursor
        mgr.start_run("active", run_id="active_run", background=True)
        assert block_entered.wait(timeout=3.0)

        with (
            LocalRunServer(mgr) as srv,
            httpx.Client(base_url=srv.url, trust_env=False, timeout=5.0) as client,
        ):
            # Active/unsettled run rejects post-run report/revalidate with 409.
            assert client.post("/runs/active_run/report").status_code == 409
            assert client.post("/runs/active_run/revalidate").status_code == 409
            assert client.post("/runs/missing_run/report").status_code == 404
            assert client.get("/runs/missing_run/traffic").status_code == 404

            # Allowlisted traffic search + masking + negative param rejection.
            tr_resp = client.get(
                "/runs/done_run/traffic",
                params={"intent_id": "i1", "status_code": 200, "limit": 10, "offset": 0},
            )
            assert tr_resp.status_code == 200
            assert tr_resp.json()["total"] == 1
            assert "secret-jwt" not in tr_resp.text
            assert "secret-query-val" not in tr_resp.text
            assert seen_filters[-1] == (
                "done_run",
                {"intent_id": "i1", "status_code": 200, "limit": 10, "offset": 0},
            )
            assert client.get("/runs/done_run/traffic?run_id=other").status_code == 400
            assert client.get("/runs/done_run/traffic?status_code=999").status_code == 400
            assert client.get("/runs/done_run/traffic?intent_id=cross_run_leak").status_code == 500

            # POST /runs/{id}/report with empty body and allowlisted options.
            assert client.post("/runs/done_run/report").status_code == 200
            rep_resp = client.post(
                "/runs/done_run/report",
                json={"auto_discover": False, "note": "bind evidence", "strict": False},
            )
            assert rep_resp.status_code == 200
            assert rep_resp.json()["vulnerabilities"][0]["snapshot_ids"] == ["snap-bound-1"]
            assert seen_report_opts[-1] == {
                "auto_discover": False,
                "note": "bind evidence",
                "strict": False,
            }
            assert (
                client.post(
                    "/runs/done_run/report", json={"bindings_by_vulnerability": {}}
                ).status_code
                == 400
            )
            assert client.post("/runs/done_run/report", json={"out_dir": "/tmp"}).status_code == 400

            # POST /runs/{id}/revalidate with empty body and allowlisted options.
            assert client.post("/runs/done_run/revalidate").status_code == 200
            rev_resp = client.post(
                "/runs/done_run/revalidate",
                json={"required_headers": ["Content-Security-Policy"], "note": "n", "strict": True},
            )
            assert rev_resp.status_code == 200
            assert rev_resp.json()["vulnerabilities"][0]["revalidation_status"] == "confirmed"
            assert seen_reval_opts[-1] == {
                "required_headers": ("content-security-policy",),
                "note": "n",
                "strict": True,
            }
            for rejected in ({"timeout_s": 5.0}, {"auto_discover": True}, {"strict": "yes"}):
                assert client.post("/runs/done_run/revalidate", json=rejected).status_code == 400
            assert (
                client.post(
                    "/runs/done_run/revalidate", json={"url": "http://evil.invalid"}
                ).status_code
                == 400
            )

            # Verify RunManager appended report_updated & revalidation_completed events.
            page = client.get("/runs/done_run/events", params={"after_seq": settled_cursor})
            assert page.status_code == 200
            payload = page.json()
            assert not payload["has_more"]
            assert [e["event"] for e in payload["events"]] == [
                "report_updated",
                "report_updated",
                "revalidation_completed",
                "revalidation_completed",
            ]
    finally:
        block_release.set()
        mgr.shutdown()


def test_shutdown_aborts_partial_request_and_joins_handler_threads(tmp_path: Path):
    decision = json.dumps({"action": "complete", "summary": "done", "intents": []})
    harness = Harness(
        HarnessConfig(log_dir=tmp_path),
        model=ScriptedClient([ModelResponse(Message("assistant", decision), FinishReason.STOP)]),
        tools=[],
    )
    mgr = harness.create_manager()
    try:
        srv = LocalRunServer(mgr, ServerConfig(request_timeout_s=10.0))
        srv.start()
        httpd = srv._httpd
        assert httpd is not None
        sock = socket.create_connection((srv.host, srv.port), timeout=5.0)
        try:
            sock.sendall(
                b"POST /runs HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 200\r\n\r\n"
                b'{"objective":"half'
            )
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with httpd._active_lock:
                    if len(httpd._active_threads) == 1:
                        break
                time.sleep(0.01)
            with httpd._active_lock:
                assert len(httpd._active_threads) == 1

            started = time.monotonic()
            srv.close(wait_s=1.5)
            elapsed = time.monotonic() - started
            assert elapsed < 1.2
            with httpd._active_lock:
                assert not httpd._active_threads
                assert not httpd._active_sockets
            assert mgr.list_runs() == ()
        finally:
            sock.close()
    finally:
        mgr.shutdown()


def test_sse_continuous_backlog_respects_absolute_stream_deadline():
    class _BacklogManager:
        def __init__(self) -> None:
            self.status = RunLifecycleStatus.RUNNING
            self.snap_running = RunSnapshot(
                run_id="r_stream",
                objective=ObjectiveSpec("stream"),
                status=RunLifecycleStatus.RUNNING,
            )
            self.snap_done = RunSnapshot(
                run_id="r_stream",
                objective=ObjectiveSpec("stream"),
                status=RunLifecycleStatus.COMPLETED,
                stop_reason=EngineStopReason.PLANNER_COMPLETED,
            )

        def start_run(self, spec, *, run_id=None, out_dir=None, background=False):
            return self.snap_running

        def list_runs(self, *, status=None):
            return (self.get_snapshot("r_stream"),)

        def get_snapshot(self, run_id):
            if run_id != "r_stream":
                raise EngineError(f"unknown run_id: {run_id}")
            if self.status is RunLifecycleStatus.COMPLETED:
                return self.snap_done
            return self.snap_running

        def cancel_run(self, run_id, *, reason="cancelled"):
            return self.get_snapshot(run_id)

        def get_events(self, run_id, *, after_seq=0, limit=None, intent_id=None):
            time.sleep(0.01)
            batch = tuple(
                EngineEvent(
                    seq=after_seq + idx + 1,
                    ts="2026-11-17T00:00:00+00:00",
                    run_id=run_id,
                    event="worker_event",
                    data={"i": after_seq + idx + 1},
                )
                for idx in range(min(limit or 5, 5))
            )
            return EventPage(
                run_id=run_id,
                events=batch,
                next_cursor=batch[-1].seq,
                has_more=True,
            )

        def get_state(self, run_id):
            return ExplorationState(run_id=run_id)

        def get_result(self, run_id):
            return None

        def get_artifacts(self, run_id):
            return {"run_id": run_id}

        def search_traffic(self, run_id, **filters):
            return ()

        def update_report(self, run_id, **options):
            raise NotImplementedError

        def revalidate_run(self, run_id, **options):
            raise NotImplementedError

        def export_run(self, run_id, fmt):
            raise NotImplementedError

        def shutdown(self, *, wait=True):
            return None

    mgr = _BacklogManager()
    cfg = ServerConfig(
        max_concurrent_streams=1,
        max_stream_duration_s=0.15,
        stream_poll_interval_s=0.01,
    )
    with (
        LocalRunServer(mgr, cfg) as srv,
        httpx.Client(base_url=srv.url, trust_env=False, timeout=2.0) as client,
    ):
        # Continuous had_more=True backlog while running must stop at max_stream_duration_s.
        t0 = time.monotonic()
        r1 = client.get("/runs/r_stream/events/stream?after_seq=0")
        assert time.monotonic() - t0 < 1.0
        assert r1.status_code == 200
        frames_1 = _parse_sse_frames(r1.text)
        assert frames_1[-1]["event"] == "stream_timeout"
        assert json.loads(frames_1[-1]["data"])["next_cursor"] > 0

        # Terminal run with continuous had_more=True backlog also respects deadline & stream slot.
        mgr.status = RunLifecycleStatus.COMPLETED
        t1 = time.monotonic()
        r2 = client.get("/runs/r_stream/events/stream?after_seq=0")
        assert time.monotonic() - t1 < 1.0
        assert r2.status_code == 200
        frames_2 = _parse_sse_frames(r2.text)
        assert frames_2[-1]["event"] == "stream_timeout"


def test_http_constraints_accept_time_fields_and_planner_caps_strictly():
    from base_harness.server.api import _HttpApiError, _parse_constraints

    ok = _parse_constraints(
        {
            "max_run_seconds": 600,
            "planner_round_timeout_s": 60.5,
            "request_timeout_s": None,
            "finalize_reserve_s": 30,
            "max_planner_steps_per_round": 6,
            "max_planner_tool_calls_per_round": 0,
            "min_intent_steps": 40,
            "min_intent_tool_calls": 60,
        }
    )
    assert (ok.max_run_seconds, ok.planner_round_timeout_s) == (600.0, 60.5)
    assert ok.request_timeout_s is None and ok.finalize_reserve_s == 30.0
    assert ok.max_planner_steps_per_round == 6 and ok.max_planner_tool_calls_per_round == 0
    assert (ok.min_intent_steps, ok.min_intent_tool_calls) == (40, 60)
    assert _parse_constraints({"max_run_seconds": None}).max_run_seconds is None
    assert _parse_constraints({"max_permission_revisions": 0}).max_permission_revisions == 0

    for bad in (
        {"max_run_seconds": True},
        {"max_run_seconds": "5"},
        {"max_run_seconds": 0},
        {"max_run_seconds": -1},
        {"max_run_seconds": float("inf")},
        {"max_run_seconds": 90_000},
        {"finalize_reserve_s": None},
        {"max_run_seconds": 60, "finalize_reserve_s": 60},  # reserve must be < run
        {"max_run_seconds": 600, "unknown_time": 1},
        {"planner_round_timeout_s": True},
        {"planner_round_timeout_s": "60"},
        {"request_timeout_s": 0},
        {"request_timeout_s": float("nan")},
        {"finalize_reserve_s": True},
        {"max_run_seconds": 1e9},
        {"min_intent_steps": -1},
        {"min_intent_tool_calls": True},
        {"max_permission_revisions": 2},
    ):
        with pytest.raises(_HttpApiError) as info:
            _parse_constraints(bad)
        assert info.value.status == 400, bad


def test_http_start_pins_private_documents_without_public_body(tmp_path: Path):
    from base_harness.documents import read_document
    from base_harness.run_db import NAME

    harness = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path),
        model=_CallableModel(lambda *_args: _decision_json("complete", "done")),
        tools=[],
    )
    manager = harness.create_manager(out_dir=tmp_path)
    try:
        with (
            LocalRunServer(manager) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=10.0) as client,
        ):
            response = client.post(
                "/runs",
                json={
                    "run_id": "private_docs",
                    "objective": "compare later",
                    "documents": {"before": "PRIVATE_MARKER", "after": "other"},
                },
            )
            assert response.status_code == 201
            manager.wait("private_docs", timeout_s=3)
            result = manager.get_result("private_docs")
            assert (
                result.objective.document_hashes["before"]
                == hashlib.sha256(b"PRIVATE_MARKER").hexdigest()
            )
            assert (
                read_document(
                    tmp_path / "private_docs", "before", result.objective.document_hashes["before"]
                )
                == "PRIVATE_MARKER"
            )
            assert b"PRIVATE_MARKER" not in (tmp_path / "private_docs" / NAME).read_bytes()
            rejected = client.post(
                "/runs",
                json={
                    "objective": "bad docs",
                    "documents": {"../bad": "secret"},
                },
            )
            assert rejected.status_code == 400
    finally:
        manager.shutdown()
