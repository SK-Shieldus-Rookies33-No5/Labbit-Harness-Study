"""End-to-end backend acceptance example (offline fixture + opt-in --live smoke).

Runs a complete bounded flow:
  Local loopback HTTP target -> Harness(use_http_proxy=True) -> HttpForwardProxy
  -> durable TrafficStore(source="proxy") -> RunManager.update_report
  -> RunManager.revalidate_run -> LocalRunServer (REST/SSE/Exports: MD/JSON/CSV/ZIP).
"""

from __future__ import annotations

import argparse
import csv
import http.server
import io
import json
import os
import re
import socketserver
import threading
import time
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import openai
from dotenv import dotenv_values

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, ModelConfig, PolicyConfig
from base_harness.model import OpenAICompatClient
from base_harness.protocols import ModelClient
from base_harness.report.exporter import DefaultRunExporter
from base_harness.report.reporter import EvidenceBindingSpec
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.types import (
    EngineStopReason,
    FinishReason,
    Message,
    ModelResponse,
    PlannerAction,
    RunLifecycleStatus,
    ToolCall,
)

OFFLINE_AUTH_SECRET = "worker-secret-bearer-token"
FIXTURE_COOKIE_SECRET = "fixture-session-secret"


class _ThreadedLoopbackHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class SyntheticBackendServer:
    """Thread-safe loopback HTTP fixture supporting pre- and post-remediation states."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._remediated = False
        self._service_unavailable = False
        self._requests: list[dict[str, Any]] = []
        self._server: _ThreadedLoopbackHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        assert self._server is not None
        return str(self._server.server_address[0])

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def authority(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def base_url(self) -> str:
        return f"http://{self.authority}"

    def set_remediated(self, value: bool) -> None:
        with self._lock:
            self._remediated = bool(value)

    def set_service_unavailable(self, value: bool) -> None:
        with self._lock:
            self._service_unavailable = bool(value)

    def recorded_requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._requests]

    def _snapshot_state(self) -> tuple[bool, bool]:
        with self._lock:
            return self._remediated, self._service_unavailable

    def _record_request(self, method: str, path: str, headers: Mapping[str, str]) -> None:
        with self._lock:
            self._requests.append(
                {
                    "method": method,
                    "path": path,
                    "header_names": sorted(k.lower() for k in headers),
                }
            )

    def start(self) -> SyntheticBackendServer:
        fixture = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self._serve("GET")

            def do_HEAD(self) -> None:  # noqa: N802
                self._serve("HEAD")

            def _serve(self, method: str) -> None:
                fixture._record_request(method, self.path, self.headers)
                remediated, unavailable = fixture._snapshot_state()
                parsed = urlsplit(self.path)

                if unavailable:
                    payload = json.dumps({"error": "upstream unavailable"}).encode("utf-8")
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if method != "HEAD":
                        self.wfile.write(payload)
                    return

                extra_headers: list[tuple[str, str]] = []
                if parsed.path == "/":
                    status = 200
                    body_obj: dict[str, Any] = {
                        "service": "synthetic-backend",
                        "endpoints": ["/api/items?id=1", "/api/legacy?id=1"],
                    }
                elif parsed.path == "/api/items":
                    status = 200
                    body_obj = {
                        "items": [{"id": 1, "name": "alpha"}],
                        "status": "ok",
                    }
                    extra_headers.append(
                        ("Set-Cookie", f"sid={FIXTURE_COOKIE_SECRET}; HttpOnly; Path=/")
                    )
                    if remediated:
                        extra_headers.extend(
                            [
                                ("Content-Security-Policy", "default-src 'self'"),
                                ("X-Content-Type-Options", "nosniff"),
                                ("X-Frame-Options", "DENY"),
                            ]
                        )
                elif parsed.path == "/api/legacy":
                    status = 200
                    body_obj = {"legacy": True, "note": "legacy custom workflow"}
                else:
                    status = 404
                    body_obj = {"error": "not found"}

                payload = json.dumps(body_obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                for name, value in extra_headers:
                    self.send_header(name, value)
                self.send_header("Connection", "close")
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(payload)

        server = _ThreadedLoopbackHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"synthetic-backend-{server.server_address[1]}",
            daemon=True,
        )
        self._server = server
        self._thread = thread
        thread.start()
        return self

    def close(self) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            try:
                server.shutdown()
            finally:
                server.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)

    def __enter__(self) -> SyntheticBackendServer:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.close()


class BackendAcceptanceOfflineModel:
    """Deterministic multi-round model exercising discovery, proxy HTTP, and two findings."""

    def __init__(self, base_url: str) -> None:
        self._base_url = base_url.rstrip("/")
        self._lock = threading.Lock()
        self._seq = 0

    def _next_id(self, prefix: str) -> str:
        with self._lock:
            self._seq += 1
            return f"{prefix}_{self._seq}"

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        _ = tools
        system = messages[0].content
        if "iterative exploration planner" in system:
            return self._planner_turn(messages)
        return self._worker_turn(messages)

    def _planner_turn(self, messages: Sequence[Message]) -> ModelResponse:
        state = json.loads(messages[-1].content)
        round_index = state["round_index"]
        findings = state["findings"]

        if round_index == 1:
            decision = {
                "action": "continue",
                "summary": "Round 1: discover endpoints on synthetic loopback target.",
                "intents": [
                    {
                        "id": "discover_api",
                        "intent": "Discover API endpoints",
                        "target": f"{self._base_url}/",
                        "task": f"Fetch {self._base_url}/ and report endpoints.",
                        "instructions": "Use http_request on the root index URL.",
                        "tools": ["http_request"],
                        "max_steps": 3,
                        "max_tool_calls": 2,
                    }
                ],
            }
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

        if round_index == 2 and not findings:
            prior_text = " ".join(s.get("final_text", "") for s in state["prior_summaries"])
            match = re.search(r"/api/items\?id=[0-9]+", prior_text)
            items_path = match.group(0) if match else "/api/items?id=1"
            decision = {
                "action": "continue",
                "summary": f"Round 2: audit {items_path} headers and legacy endpoint.",
                "intents": [
                    {
                        "id": "audit_endpoints",
                        "intent": "Audit security headers and legacy workflow",
                        "target": f"{self._base_url}{items_path}",
                        "task": (
                            f"Inspect {self._base_url}{items_path} and "
                            f"{self._base_url}/api/legacy?id=1, recording findings."
                        ),
                        "instructions": (
                            "Call http_request on both endpoints, then call report_finding."
                        ),
                        "tools": ["http_request", "report_finding"],
                        "max_steps": 6,
                        "max_tool_calls": 5,
                    }
                ],
            }
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

        decision = {
            "action": "complete",
            "summary": f"Completed acceptance exploration with {len(findings)} finding(s).",
            "intents": [],
        }
        return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

    def _worker_turn(self, messages: Sequence[Message]) -> ModelResponse:
        system = messages[0].content
        tool_msgs = [m for m in messages if m.role == "tool"]

        if "discover_api" in system:
            if not tool_msgs:
                return ModelResponse(
                    Message(
                        "assistant",
                        tool_calls=(
                            ToolCall(
                                self._next_id("call_root"),
                                "http_request",
                                {
                                    "url": f"{self._base_url}/",
                                    "method": "GET",
                                    "headers": {
                                        "Authorization": f"Bearer {OFFLINE_AUTH_SECRET}"
                                    },
                                },
                            ),
                        ),
                    ),
                    FinishReason.TOOL_CALLS,
                )
            return ModelResponse(
                Message(
                    "assistant",
                    "Discovered endpoints /api/items?id=1 and /api/legacy?id=1.",
                ),
                FinishReason.STOP,
            )

        # audit_endpoints worker: fetch /api/items, fetch /api/legacy, then report 2 findings.
        if len(tool_msgs) == 0:
            return ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall(
                            self._next_id("call_items"),
                            "http_request",
                            {"url": f"{self._base_url}/api/items?id=1", "method": "GET"},
                        ),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            )

        if len(tool_msgs) == 1:
            return ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall(
                            self._next_id("call_legacy"),
                            "http_request",
                            {"url": f"{self._base_url}/api/legacy?id=1", "method": "GET"},
                        ),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            )

        if len(tool_msgs) == 2:
            items_call_id = tool_msgs[0].tool_call_id or ""
            legacy_call_id = tool_msgs[1].tool_call_id or ""
            return ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall(
                            self._next_id("call_find_headers"),
                            "report_finding",
                            {
                                "check": "security-headers",
                                "verdict": "FAIL",
                                "reason_code": "MISSING_SECURITY_HEADERS",
                                "title": "Missing security headers on /api/items",
                                "target": f"{self._base_url}/api/items?id=1",
                                "rationale": (
                                    "Response lacks Content-Security-Policy, "
                                    "X-Content-Type-Options, and X-Frame-Options."
                                ),
                                "evidence": [
                                    {
                                        "call_id": items_call_id,
                                        "note": "Observed JSON response missing security headers",
                                        "field": "/response/body/text",
                                        "quote": "alpha",
                                    }
                                ],
                                "remediation": "Add CSP, X-Content-Type-Options, X-Frame-Options.",
                            },
                        ),
                        ToolCall(
                            self._next_id("call_find_legacy"),
                            "report_finding",
                            {
                                "check": "custom-workflow",
                                "verdict": "REVIEW",
                                "reason_code": "MANUAL_WORKFLOW_REVIEW",
                                "title": "Custom legacy workflow requires manual verification",
                                "target": f"{self._base_url}/api/legacy?id=1",
                                "rationale": "Custom legacy workflow cannot be auto-verified.",
                                "evidence": [
                                    {
                                        "call_id": legacy_call_id,
                                        "note": "Observed legacy workflow indicator",
                                        "field": "/response/body/text",
                                        "quote": "legacy",
                                    }
                                ],
                                "remediation": "Verify legacy workflow controls manually.",
                            },
                        ),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            )

        return ModelResponse(
            Message(
                "assistant",
                "Recorded security-headers and custom-workflow findings with cited evidence.",
            ),
            FinishReason.STOP,
        )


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


@dataclass(frozen=True, slots=True)
class ProviderProbeResult:
    """Safe provider metadata without secret values."""

    available: bool
    source: str
    base_url: str
    model: str
    api_key_env: str
    api_key_present: bool
    reason: str = ""
    file_config: dict[str, Any] = field(default_factory=dict)
    effective_config: dict[str, Any] = field(default_factory=dict)

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "source": self.source,
            "base_url": self.base_url,
            "model": self.model,
            "api_key_env": self.api_key_env,
            "api_key_present": self.api_key_present,
            "reason": self.reason,
            "file_config": dict(self.file_config),
            "effective_config": dict(self.effective_config),
        }


def _object_field_presence(obj: Any) -> tuple[list[str], list[str]]:
    """Return sorted (present_field_names, non_null_field_names) without reading field values."""
    if obj is None:
        return [], []
    all_keys: set[str] = set()
    non_null_keys: set[str] = set()
    model_fields = getattr(type(obj), "model_fields", None)
    if isinstance(model_fields, Mapping):
        for key in model_fields:
            all_keys.add(str(key))
            if getattr(obj, str(key), None) is not None:
                non_null_keys.add(str(key))
    elif hasattr(obj, "__dict__"):
        for key, val in vars(obj).items():
            key_str = str(key)
            if key_str.startswith("_") or key_str == "model_extra":
                continue
            all_keys.add(key_str)
            if val is not None:
                non_null_keys.add(key_str)
    extras = getattr(obj, "model_extra", None)
    if isinstance(extras, Mapping):
        for key, val in extras.items():
            key_str = f"model_extra.{key}"
            all_keys.add(key_str)
            if val is not None:
                non_null_keys.add(key_str)
    return sorted(all_keys), sorted(non_null_keys)


def sanitize_completion_metadata(
    *,
    call_index: int,
    payload: Mapping[str, Any],
    config: ModelConfig,
    response: Any = None,
    latency_s: float = 0.0,
    error: BaseException | None = None,
) -> dict[str, Any]:
    """Build sanitized metadata for one chat completion call without raw content or secrets."""
    messages = payload.get("messages") or ()
    first_content = ""
    if messages:
        first_msg = messages[0]
        first_content = str(
            first_msg.get("content", "")
            if isinstance(first_msg, Mapping)
            else getattr(first_msg, "content", "")
        )
    role_hint = "planner" if "iterative exploration planner" in first_content else "worker"

    request_meta: dict[str, Any] = {
        "model": str(payload.get("model", "")),
        "temperature": payload.get("temperature"),
        "max_tokens": payload.get("max_tokens"),
        "reasoning_effort": str(payload.get("reasoning_effort", "")),
        "tools_count": len(payload.get("tools") or ()),
        "has_response_format": "response_format" in payload,
        "response_format_type": (
            str(payload["response_format"].get("type", ""))
            if isinstance(payload.get("response_format"), Mapping)
            else (
                type(payload["response_format"]).__name__
                if "response_format" in payload
                else ""
            )
        ),
        "timeout_s": config.timeout_s,
        "max_retries": config.max_retries,
    }
    if role_hint == "planner" and len(messages) >= 2:
        last_msg = messages[-1]
        last_content = str(
            last_msg.get("content", "")
            if isinstance(last_msg, Mapping)
            else getattr(last_msg, "content", "")
        )
        try:
            state_obj = json.loads(last_content)
        except ValueError:
            state_obj = None
        if isinstance(state_obj, Mapping):
            request_meta["planner_round_index"] = state_obj.get("round_index")
            request_meta["prior_summaries_count"] = len(state_obj.get("prior_summaries") or ())
            request_meta["prior_decisions_count"] = len(state_obj.get("prior_decisions") or ())
            request_meta["findings_count"] = len(state_obj.get("findings") or ())

    record: dict[str, Any] = {
        "call_index": call_index,
        "role_hint": role_hint,
        "latency_s": round(latency_s, 4),
        "request": request_meta,
    }
    if error is not None:
        record["error"] = {"type": type(error).__name__}
        return record

    top_fields, top_non_null = _object_field_presence(response)
    choices = getattr(response, "choices", None) or ()
    resp_meta: dict[str, Any] = {
        "top_level_fields": top_fields,
        "top_level_non_null_fields": top_non_null,
        "choices_count": len(choices),
        "response_model": str(getattr(response, "model", "") or ""),
    }
    if choices:
        choice = choices[0]
        finish_reason = getattr(choice, "finish_reason", None)
        message = getattr(choice, "message", None)
        msg_fields, msg_non_null = _object_field_presence(message)
        raw_content = getattr(message, "content", None)
        is_str = isinstance(raw_content, str)
        content_len = len(raw_content) if is_str else 0
        stripped = raw_content.strip() if is_str else ""
        lstripped = raw_content.lstrip() if is_str else ""
        rstripped = raw_content.rstrip() if is_str else ""

        content_json_valid = False
        content_json_error = ""
        if is_str:
            try:
                json.loads(raw_content)
                content_json_valid = True
            except json.JSONDecodeError as exc:
                content_json_error = (
                    f"JSONDecodeError: {exc.msg}: line {exc.lineno} column {exc.colno} "
                    f"(char {exc.pos})"
                )
            except ValueError as exc:
                content_json_error = type(exc).__name__
        else:
            content_json_error = f"non-string content ({type(raw_content).__name__})"

        extras = getattr(message, "model_extra", None) or {}
        reasoning_candidates = (
            ("reasoning_content", getattr(message, "reasoning_content", None)),
            ("reasoning", getattr(message, "reasoning", None)),
            (
                "model_extra.reasoning_content",
                extras.get("reasoning_content") if isinstance(extras, Mapping) else None,
            ),
            (
                "model_extra.reasoning",
                extras.get("reasoning") if isinstance(extras, Mapping) else None,
            ),
        )
        reasoning_source = ""
        reasoning_type = "NoneType"
        reasoning_length = 0
        reasoning_present = False
        for src_name, src_val in reasoning_candidates:
            if src_val is not None and src_val != "":
                reasoning_present = True
                reasoning_source = src_name
                reasoning_type = type(src_val).__name__
                reasoning_length = len(src_val) if isinstance(src_val, str) else 0
                break
        if not reasoning_present:
            for src_name, src_val in reasoning_candidates:
                if src_val is not None:
                    reasoning_source = src_name
                    reasoning_type = type(src_val).__name__
                    break

        raw_calls = getattr(message, "tool_calls", None) or ()
        usage = getattr(response, "usage", None)
        usage_counts: dict[str, int] = {}
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            val = getattr(usage, key, None)
            if isinstance(val, int) and not isinstance(val, bool):
                usage_counts[key] = val
        details = getattr(usage, "completion_tokens_details", None)
        reasoning_tokens = getattr(details, "reasoning_tokens", None)
        if isinstance(reasoning_tokens, int) and not isinstance(reasoning_tokens, bool):
            usage_counts["reasoning_tokens"] = reasoning_tokens

        req_max_tokens = payload.get("max_tokens")
        completion_tokens = usage_counts.get("completion_tokens")
        token_truncated = finish_reason == "length" or (
            isinstance(completion_tokens, int)
            and isinstance(req_max_tokens, int)
            and completion_tokens >= req_max_tokens
        )

        resp_meta.update(
            {
                "finish_reason": finish_reason,
                "message_fields": msg_fields,
                "message_non_null_fields": msg_non_null,
                "content_type": type(raw_content).__name__,
                "content_length": content_len,
                "content_stripped_length": len(stripped),
                "content_is_blank": not bool(stripped),
                "content_starts_with_fence": lstripped.startswith("```"),
                "content_starts_with_think_tag": lstripped.startswith("<think>"),
                "content_starts_with_brace": lstripped.startswith("{"),
                "content_ends_with_brace": rstripped.endswith("}"),
                "content_json_valid": content_json_valid,
                "content_json_error": content_json_error,
                "reasoning_present": reasoning_present,
                "reasoning_source": reasoning_source,
                "reasoning_type": reasoning_type,
                "reasoning_length": reasoning_length,
                "tool_calls_count": len(raw_calls),
                "tool_call_names": [
                    str(getattr(getattr(tc, "function", None), "name", "")) for tc in raw_calls
                ],
                "usage": usage_counts,
                "token_truncated": token_truncated,
            }
        )
    record["response"] = resp_meta
    return record


class _MetadataCapturingCompletions:
    def __init__(self, wrapper: _MetadataCapturingOpenAI) -> None:
        self._wrapper = wrapper

    def create(self, **payload: Any) -> Any:
        return self._wrapper._create_completion(**payload)


class _MetadataCapturingChat:
    def __init__(self, wrapper: _MetadataCapturingOpenAI) -> None:
        self.completions = _MetadataCapturingCompletions(wrapper)


class _MetadataCapturingOpenAI:
    """Thread-safe SDK wrapper recording sanitized request/response metadata only."""

    def __init__(
        self,
        inner: Any,
        config: ModelConfig,
        *,
        deadline_monotonic: float | None = None,
    ) -> None:
        self._inner = inner
        self._config = config
        self._deadline_monotonic = deadline_monotonic
        self._lock = threading.Lock()
        self._records: list[dict[str, Any]] = []
        self._counter = 0
        self.chat = _MetadataCapturingChat(self)

    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._records]

    def _create_completion(self, **payload: Any) -> Any:
        with self._lock:
            self._counter += 1
            call_index = self._counter

        if self._deadline_monotonic is not None and time.monotonic() >= self._deadline_monotonic:
            url = self._config.base_url.rstrip("/") + "/chat/completions"
            err = openai.APITimeoutError(request=httpx.Request("POST", url))
            rec = sanitize_completion_metadata(
                call_index=call_index,
                payload=payload,
                config=self._config,
                error=err,
            )
            with self._lock:
                self._records.append(rec)
            raise err

        started = time.monotonic()
        try:
            response = self._inner.chat.completions.create(**payload)
        except Exception as exc:
            rec = sanitize_completion_metadata(
                call_index=call_index,
                payload=payload,
                config=self._config,
                latency_s=time.monotonic() - started,
                error=exc,
            )
            with self._lock:
                self._records.append(rec)
            raise

        rec = sanitize_completion_metadata(
            call_index=call_index,
            payload=payload,
            config=self._config,
            response=response,
            latency_s=time.monotonic() - started,
        )
        with self._lock:
            self._records.append(rec)
        return response


def _probe_openai_endpoint(
    base_url: str, api_key: str, *, timeout_s: float = 3.0
) -> tuple[bool, str]:
    url = base_url.rstrip("/") + "/models"
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    try:
        resp = httpx.get(url, headers=headers, timeout=timeout_s, trust_env=False)
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if resp.status_code == 200:
        return True, "models endpoint reachable (HTTP 200)"
    return False, f"models endpoint returned HTTP {resp.status_code}"


def _bounded_doc_candidate(
    source: str,
    doc: Mapping[str, Any],
    api_key_env: str,
    api_key: str,
) -> tuple[
    str, str, str, str, str, float, float, int, str, int, dict[str, Any], dict[str, Any]
]:
    raw_timeout = float(doc.get("timeout_s", 45.0))
    raw_temperature = float(doc.get("temperature", 0.0))
    raw_max_tokens = int(doc.get("max_tokens", 2048))
    raw_reasoning = str(doc.get("reasoning_effort", ""))
    raw_retries = int(doc.get("max_retries", 1))
    file_config = {
        "timeout_s": raw_timeout,
        "temperature": raw_temperature,
        "max_tokens": raw_max_tokens,
        "reasoning_effort": raw_reasoning,
        "max_retries": raw_retries,
    }
    timeout_s = min(raw_timeout, 45.0)
    temperature = raw_temperature
    max_tokens = min(raw_max_tokens, 2048)
    reasoning_effort = "none"
    max_retries = 0
    effective_config = {
        "timeout_s": timeout_s,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "reasoning_effort": reasoning_effort,
        "max_retries": max_retries,
    }
    return (
        source,
        str(doc.get("base_url", "")),
        str(doc.get("model", "")),
        api_key_env,
        api_key,
        timeout_s,
        temperature,
        max_tokens,
        reasoning_effort,
        max_retries,
        file_config,
        effective_config,
    )


def inspect_live_provider(
    *,
    repo_root: Path | None = None,
    provider_file: Path | None = None,
    probe: bool = True,
) -> tuple[ProviderProbeResult, ModelConfig | None]:
    """Resolve an available live ModelConfig safely without printing or exposing secret values."""
    root = repo_root or Path(__file__).resolve().parents[1]

    candidates: list[
        tuple[
            str, str, str, str, str, float, float, int, str, int, dict[str, Any], dict[str, Any]
        ]
    ] = []

    if provider_file is not None:
        if not provider_file.is_file():
            return (
                ProviderProbeResult(
                    available=False,
                    source=str(provider_file),
                    base_url="",
                    model="",
                    api_key_env="",
                    api_key_present=False,
                    reason="provider file does not exist",
                ),
                None,
            )
        doc = json.loads(provider_file.read_text(encoding="utf-8"))
        env_name = str(doc.get("api_key_env", ""))
        key_val = os.environ.get(env_name, "") or str(
            dotenv_values(root.parent / ".env").get(env_name, "")
        )
        candidates.append(_bounded_doc_candidate(str(provider_file), doc, env_name, key_val))
    else:
        if os.environ.get("LLM_PROVIDER_FILE", "").strip():
            try:
                cfg = HarnessConfig.from_env()
                file_cfg = {
                    "timeout_s": cfg.model.timeout_s,
                    "temperature": cfg.model.temperature,
                    "max_tokens": cfg.model.max_tokens,
                    "reasoning_effort": cfg.model.reasoning_effort,
                    "max_retries": cfg.model.max_retries,
                }
                eff_timeout = min(cfg.model.timeout_s, 45.0)
                eff_max_tokens = min(cfg.model.max_tokens, 2048)
                eff_reasoning = cfg.model.reasoning_effort or "none"
                eff_retries = 0
                candidates.append(
                    (
                        "env:LLM_PROVIDER_FILE",
                        cfg.model.base_url,
                        cfg.model.model,
                        cfg.model.api_key_env or "LLM_PROVIDER_FILE",
                        cfg.model.api_key,
                        eff_timeout,
                        cfg.model.temperature,
                        eff_max_tokens,
                        eff_reasoning,
                        eff_retries,
                        file_cfg,
                        {
                            "timeout_s": eff_timeout,
                            "temperature": cfg.model.temperature,
                            "max_tokens": eff_max_tokens,
                            "reasoning_effort": eff_reasoning,
                            "max_retries": eff_retries,
                        },
                    )
                )
            except Exception as exc:
                return (
                    ProviderProbeResult(
                        available=False,
                        source="env:LLM_PROVIDER_FILE",
                        base_url="",
                        model="",
                        api_key_env="LLM_PROVIDER_FILE",
                        api_key_present=False,
                        reason=f"{type(exc).__name__}: {exc}",
                    ),
                    None,
                )

        if os.environ.get("LLM_BASE_URL", "").strip() and os.environ.get("LLM_API_KEY", "").strip():
            eff_cfg = {
                "timeout_s": 45.0,
                "temperature": 0.0,
                "max_tokens": 2048,
                "reasoning_effort": os.environ.get("LLM_REASONING_EFFORT", "") or "none",
                "max_retries": 0,
            }
            candidates.append(
                (
                    "env:LLM_*",
                    os.environ["LLM_BASE_URL"].strip(),
                    os.environ.get("LLM_MODEL", "gpt-4o-mini").strip(),
                    "LLM_API_KEY",
                    os.environ["LLM_API_KEY"].strip(),
                    eff_cfg["timeout_s"],
                    eff_cfg["temperature"],
                    eff_cfg["max_tokens"],
                    eff_cfg["reasoning_effort"],
                    eff_cfg["max_retries"],
                    {},
                    eff_cfg,
                )
            )

        spark_json = root / "examples" / "providers" / "spark-vllm-27b.json"
        if spark_json.is_file():
            doc = json.loads(spark_json.read_text(encoding="utf-8"))
            env_name = str(doc.get("api_key_env", "VLLM_API_KEY"))
            spark_env = dotenv_values(root.parent / ".env")
            key_val = os.environ.get(env_name, "") or str(spark_env.get(env_name, ""))
            candidates.append(
                _bounded_doc_candidate(
                    "examples/providers/spark-vllm-27b.json", doc, env_name, key_val
                )
            )

        parent_env_path = root.parent / ".env"
        if parent_env_path.is_file():
            vals = dotenv_values(parent_env_path)
            if vals.get("LLM_BASE_URL") and vals.get("LLM_API_KEY"):
                eff_cfg = {
                    "timeout_s": 45.0,
                    "temperature": 0.0,
                    "max_tokens": 2048,
                    "reasoning_effort": str(vals.get("LLM_REASONING_EFFORT") or "none"),
                    "max_retries": 0,
                }
                candidates.append(
                    (
                        "../.env",
                        str(vals["LLM_BASE_URL"]),
                        str(vals.get("LLM_MODEL") or "qwen/qwen3.8-27b"),
                        "LLM_API_KEY",
                        str(vals["LLM_API_KEY"]),
                        eff_cfg["timeout_s"],
                        eff_cfg["temperature"],
                        eff_cfg["max_tokens"],
                        eff_cfg["reasoning_effort"],
                        eff_cfg["max_retries"],
                        {},
                        eff_cfg,
                    )
                )

        local_env_path = root / ".env"
        if local_env_path.is_file():
            vals = dotenv_values(local_env_path)
            if vals.get("LLM_BASE_URL") and vals.get("LLM_API_KEY"):
                eff_cfg = {
                    "timeout_s": 45.0,
                    "temperature": 0.0,
                    "max_tokens": 2048,
                    "reasoning_effort": str(vals.get("LLM_REASONING_EFFORT") or "none"),
                    "max_retries": 0,
                }
                candidates.append(
                    (
                        ".env",
                        str(vals["LLM_BASE_URL"]),
                        str(vals.get("LLM_MODEL") or ""),
                        "LLM_API_KEY",
                        str(vals["LLM_API_KEY"]),
                        eff_cfg["timeout_s"],
                        eff_cfg["temperature"],
                        eff_cfg["max_tokens"],
                        eff_cfg["reasoning_effort"],
                        eff_cfg["max_retries"],
                        {},
                        eff_cfg,
                    )
                )

    last_probe = ProviderProbeResult(
        available=False,
        source="none",
        base_url="",
        model="",
        api_key_env="",
        api_key_present=False,
        reason="no configured provider with API key found",
    )

    for (
        source,
        base_url,
        model_name,
        api_key_env,
        api_key,
        timeout_s,
        temperature,
        max_tokens,
        reasoning_effort,
        max_retries,
        file_config,
        effective_config,
    ) in candidates:
        if not base_url or not model_name or not api_key:
            last_probe = ProviderProbeResult(
                available=False,
                source=source,
                base_url=base_url,
                model=model_name,
                api_key_env=api_key_env,
                api_key_present=bool(api_key),
                reason="missing base_url, model, or api_key",
                file_config=file_config,
                effective_config=effective_config,
            )
            continue
        ok, detail = _probe_openai_endpoint(base_url, api_key) if probe else (True, "probe skipped")
        probe_res = ProviderProbeResult(
            available=ok,
            source=source,
            base_url=base_url,
            model=model_name,
            api_key_env=api_key_env,
            api_key_present=True,
            reason=detail,
            file_config=file_config,
            effective_config=effective_config,
        )
        if ok:
            return (
                probe_res,
                ModelConfig(
                    base_url=base_url,
                    model=model_name,
                    api_key=api_key,
                    timeout_s=timeout_s,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    reasoning_effort=reasoning_effort,
                    max_retries=max_retries,
                    api_key_env=api_key_env,
                ),
            )
        last_probe = probe_res

    return last_probe, None


def _execute_acceptance_run(
    *,
    out_dir: Path,
    fixture: SyntheticBackendServer,
    harness: Harness,
    run_id: str,
    max_rounds: int,
    max_intents_per_round: int,
    max_total_intents: int,
    max_total_steps: int,
    max_total_tool_calls: int,
    bind_extra_proxy_snapshot: bool,
    objective: str | None = None,
    wait_timeout_s: float = 120.0,
    diagnostics_provider: Any = None,
    planner_model: ModelClient | None = None,
) -> dict[str, Any]:
    exporter = DefaultRunExporter()
    manager = harness.create_manager(
        planner_model=planner_model,
        out_dir=out_dir,
        max_concurrent_runs=2,
        exporter=exporter,
        use_http_proxy=True,
    )
    effective_objective = objective or (
        f"Inspect {fixture.base_url}/ to discover endpoints, inspect "
        f"{fixture.base_url}/api/items?id=1 and /api/legacy?id=1, "
        "and record findings using report_finding."
    )

    try:
        with (
            LocalRunServer(
                manager, ServerConfig(host="127.0.0.1", port=0), exporter=exporter
            ) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=15.0) as client,
        ):
            start_resp = client.post(
                "/runs",
                json={
                    "run_id": run_id,
                    "objective": effective_objective,
                    "scope": {
                        "allowed_hosts": [fixture.authority],
                        "target_urls": [f"{fixture.base_url}/"],
                    },
                    "constraints": {
                        "max_rounds": max_rounds,
                        "max_intents_per_round": max_intents_per_round,
                        "max_total_intents": max_total_intents,
                        "max_total_steps": max_total_steps,
                        "max_total_tool_calls": max_total_tool_calls,
                        "max_concurrency": 1,
                    },
                    "background": True,
                },
            )
            if start_resp.status_code != 201:
                raise RuntimeError(
                    f"POST /runs failed: {start_resp.status_code} {start_resp.text}"
                )

            try:
                final_snap = manager.wait(run_id, timeout_s=wait_timeout_s)
            except TimeoutError:
                manager.cancel_run(run_id, reason="run deadline exceeded")
                raise
            initial_result = manager.get_result(run_id)
            assert initial_result is not None

            # Post-worker retrieval of durable proxy traffic (after TransactionStore.discard)
            entries = manager.search_traffic(run_id, limit=100)
            proxy_sources = sorted({e.source for e in entries})
            correlation_valid = bool(entries) and all(
                e.run_id == run_id
                and bool(e.intent_id)
                and bool(e.worker_run_id)
                and bool(e.transaction_id)
                for e in entries
            )
            serialized_traffic = json.dumps(
                [dict(e.masked_record) for e in entries], ensure_ascii=False
            )
            secrets_masked_in_traffic = (
                OFFLINE_AUTH_SECRET not in serialized_traffic
                and FIXTURE_COOKIE_SECRET not in serialized_traffic
            )
            recorded_reqs = fixture.recorded_requests()
            upstream_stripped_internal_headers = all(
                not any(h.startswith("x-harness-") for h in req["header_names"])
                for req in recorded_reqs
            )

            # Bind durable proxy evidence into a report revision
            bindings: dict[str, list[EvidenceBindingSpec]] | None = None
            if bind_extra_proxy_snapshot and initial_result.vulnerabilities and entries:
                sec_vuln = next(
                    (
                        v
                        for v in initial_result.vulnerabilities
                        if v.finding.check == "security-headers"
                    ),
                    initial_result.vulnerabilities[0],
                )
                items_entry = next(
                    (
                        e
                        for e in entries
                        if "/api/items"
                        in str((e.masked_record.get("request") or {}).get("url", ""))
                    ),
                    entries[0],
                )
                bindings = {
                    sec_vuln.vulnerability_id: [
                        EvidenceBindingSpec(
                            transaction_id=items_entry.transaction_id,
                            worker_run_id=items_entry.worker_run_id,
                            intent_id=items_entry.intent_id,
                            field="/response/status",
                            quote="200",
                            note="Bound from durable proxy traffic store",
                        )
                    ]
                }

            revised_result = manager.update_report(
                run_id,
                bindings_by_vulnerability=bindings,
                note="Bind durable proxy traffic evidence",
            )

            # Also exercise HTTP traffic/report/revalidation server endpoints
            traffic_resp = client.get(f"/runs/{run_id}/traffic", params={"limit": 100})
            report_resp = client.post(
                f"/runs/{run_id}/report",
                json={"note": "HTTP server report revision check"},
            )

            # Remediate the synthetic fixture and run independent safe HTTP revalidation
            fixture.set_remediated(True)
            reval_resp = client.post(f"/runs/{run_id}/revalidate", json={})
            revalidated_result = manager.get_result(run_id)
            assert revalidated_result is not None

            # Fetch server results, artifacts, paginated events, SSE stream, and exports
            res_resp = client.get(f"/runs/{run_id}/results")
            art_resp = client.get(f"/runs/{run_id}/artifacts")
            ev_resp = client.get(
                f"/runs/{run_id}/events", params={"after_seq": 0, "limit": 100}
            )
            sse_resp = client.get(
                f"/runs/{run_id}/events/stream",
                params={"after_seq": 0},
                headers={"Accept": "text/event-stream"},
            )
            md_resp = client.get(f"/runs/{run_id}/exports/markdown")
            json_resp = client.get(f"/runs/{run_id}/exports/json")
            csv_resp = client.get(f"/runs/{run_id}/exports/csv")
            zip_resp = client.get(f"/runs/{run_id}/exports/evidence_zip")

            for name, resp in (
                ("traffic", traffic_resp),
                ("report", report_resp),
                ("revalidate", reval_resp),
                ("results", res_resp),
                ("artifacts", art_resp),
                ("events", ev_resp),
                ("sse", sse_resp),
                ("export_markdown", md_resp),
                ("export_json", json_resp),
                ("export_csv", csv_resp),
                ("export_zip", zip_resp),
            ):
                if resp.status_code != 200:
                    raise RuntimeError(
                        f"GET/POST {name} failed: {resp.status_code} {resp.text}"
                    )

            traffic_http_payload = traffic_resp.json()
            server_text_blob_extra = traffic_resp.text + report_resp.text + reval_resp.text

            events_payload = ev_resp.json()
            event_names = [ev["event"] for ev in events_payload["events"]]
            event_seqs = [ev["seq"] for ev in events_payload["events"]]
            sse_frames = _parse_sse_frames(sse_resp.text)

            csv_rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
            with zipfile.ZipFile(io.BytesIO(zip_resp.content), mode="r") as zf:
                zip_members = sorted(zf.namelist())
                zip_member_text = "".join(
                    zf.read(name).decode("utf-8", errors="replace") for name in zip_members
                )

            # Ensure no raw secrets leak in any served HTTP response, including the SSE
            # stream, the artifact listing, and the decoded content of every ZIP member.
            server_text_blob = (
                server_text_blob_extra
                + res_resp.text
                + art_resp.text
                + md_resp.text
                + json_resp.text
                + csv_resp.text
                + ev_resp.text
                + sse_resp.text
                + zip_member_text
            )
            secrets_masked_in_server = (
                OFFLINE_AUTH_SECRET not in server_text_blob
                and FIXTURE_COOKIE_SECRET not in server_text_blob
            )

            diag_list = (
                list(diagnostics_provider.records()) if diagnostics_provider is not None else []
            )
            planner_completed = (
                final_snap.status is RunLifecycleStatus.COMPLETED
                and final_snap.stop_reason is EngineStopReason.PLANNER_COMPLETED
                and bool(revalidated_result.completed)
            )
            round1_summaries = [
                item for item in revalidated_result.state.summaries if item.round_index == 1
            ]
            round1_feedback_present = any(
                item.steps >= 1 and (bool(item.final_text.strip()) or bool(item.tool_activities))
                for item in round1_summaries
            )
            round2_continue = any(
                decision.round_index == 2
                and decision.action is PlannerAction.CONTINUE
                and len(decision.intents) >= 1
                for decision in revalidated_result.state.decisions
            )
            round2plus_summary_present = any(
                item.round_index >= 2 and item.steps >= 1
                for item in revalidated_result.state.summaries
            )
            complete_decision_present = any(
                decision.round_index >= 3 and decision.action is PlannerAction.COMPLETE
                for decision in revalidated_result.state.decisions
            )
            planner_r2_diags = [
                item
                for item in diag_list
                if item.get("role_hint") == "planner"
                and item.get("request", {}).get("planner_round_index") == 2
            ]
            prior_summaries_diag_ok = not planner_r2_diags or any(
                int(item.get("request", {}).get("prior_summaries_count", 0)) >= 1
                for item in planner_r2_diags
            )
            round2_feedback_with_prior_summaries = (
                round1_feedback_present
                and round2_continue
                and round2plus_summary_present
                and complete_decision_present
                and prior_summaries_diag_ok
            )

            r2plus_intent_ids = {
                intent.id
                for decision in revalidated_result.state.decisions
                if decision.round_index >= 2
                for intent in decision.intents
            }
            proxy_entry_paths: list[tuple[str, str]] = [
                (
                    entry.intent_id,
                    urlsplit(str((entry.masked_record.get("request") or {}).get("url", ""))).path,
                )
                for entry in entries
                if entry.source == "proxy"
            ]
            root_proxied = any(path == "/" for _, path in proxy_entry_paths)
            second_proxied_r2 = any(
                path in {"/api/items", "/api/legacy"} and intent_id in r2plus_intent_ids
                for intent_id, path in proxy_entry_paths
            )
            fixture_paths = {urlsplit(str(req.get("path", ""))).path for req in recorded_reqs}
            second_endpoint_observed = (
                root_proxied
                and second_proxied_r2
                and "/" in fixture_paths
                and bool(fixture_paths & {"/api/items", "/api/legacy"})
            )
            multi_round_feedback_verified = (
                planner_completed
                and round2_feedback_with_prior_summaries
                and second_endpoint_observed
            )

            run_dir = out_dir / run_id
            payload: dict[str, Any] = {
                "run_id": run_id,
                "target_url": fixture.base_url,
                "status": final_snap.status.value,
                "stop_reason": final_snap.stop_reason.value if final_snap.stop_reason else "",
                "error": final_snap.error,
                "completed": revalidated_result.completed,
                "objective_completed": bool(revalidated_result.completed),
                "planner_completed": planner_completed,
                "round2_feedback_with_prior_summaries": round2_feedback_with_prior_summaries,
                "second_endpoint_observed": second_endpoint_observed,
                "multi_round_feedback_verified": multi_round_feedback_verified,
                "rounds": revalidated_result.state.round_index,
                "intents_executed": revalidated_result.state.intents_executed,
                "steps_used": revalidated_result.state.steps_used,
                "tool_calls_used": revalidated_result.state.tool_calls_used,
                "planner_steps_used": revalidated_result.state.planner_steps_used,
                "budgets": {
                    "max_rounds": max_rounds,
                    "max_intents_per_round": max_intents_per_round,
                    "max_total_intents": max_total_intents,
                    "max_total_steps": max_total_steps,
                    "max_total_tool_calls": max_total_tool_calls,
                },
                "decisions": [
                    {
                        "round_index": idx + 1,
                        "action": decision.action.value,
                        "intent_ids": [intent.id for intent in decision.intents],
                        "summary": decision.summary,
                    }
                    for idx, decision in enumerate(revalidated_result.state.decisions)
                ],
                "worker_summaries": [
                    {
                        "round_index": item.round_index,
                        "intent_id": item.intent_id,
                        "target": item.target,
                        "stop_reason": item.stop_reason.value,
                        "steps": item.steps,
                        "tool_calls": item.tool_calls,
                        "progressed": item.progressed,
                        "final_text": item.final_text,
                    }
                    for item in revalidated_result.state.summaries
                ],
                "traffic": {
                    "entries_count": len(entries),
                    "sources": proxy_sources,
                    "correlation_valid": correlation_valid,
                    "secrets_masked": secrets_masked_in_traffic,
                    "upstream_stripped_internal_headers": upstream_stripped_internal_headers,
                },
                "snapshots": {
                    "initial_count": len(initial_result.evidence_snapshots),
                    "revised_count": len(revised_result.evidence_snapshots),
                    "revalidated_count": len(revalidated_result.evidence_snapshots),
                    "originals_preserved": all(
                        s in revalidated_result.evidence_snapshots
                        for s in initial_result.evidence_snapshots
                    ),
                },
                "vulnerabilities": [
                    {
                        "id": v.vulnerability_id,
                        "check": v.finding.check,
                        "verdict": v.finding.verdict.value,
                        "revalidation_status": v.revalidation_status.value,
                        "snapshot_count": len(v.snapshot_ids),
                    }
                    for v in revalidated_result.vulnerabilities
                ],
                "artifacts": {
                    "traffic_db_exists": (run_dir / "traffic.sqlite3").is_file(),
                    "report_history_exists": (
                        run_dir / "revisions" / "report.history.json"
                    ).is_file(),
                    "revalidation_history_exists": (
                        run_dir / "revalidation.history.json"
                    ).is_file(),
                },
                "server": {
                    "traffic_total": traffic_http_payload.get("total", 0),
                    "events_count": len(event_names),
                    "event_seqs_monotonic": event_seqs == sorted(event_seqs)
                    and len(set(event_seqs)) == len(event_seqs),
                    "has_report_updated_event": "report_updated" in event_names,
                    "has_revalidation_completed_event": "revalidation_completed" in event_names,
                    "sse_ends_cleanly": bool(sse_frames)
                    and sse_frames[-1].get("event") == "stream_end",
                    "csv_row_count": len(csv_rows),
                    "zip_members": zip_members,
                    "markdown_bytes": len(md_resp.content),
                    "json_bytes": len(json_resp.content),
                    "secrets_masked": secrets_masked_in_server,
                },
            }
            if diagnostics_provider is not None:
                payload["model_diagnostics"] = diag_list
            return payload
    finally:
        manager.shutdown()


def run_offline_acceptance(
    out_dir: Path, *, run_id: str | None = None
) -> dict[str, Any]:
    """Run deterministic offline acceptance suite end-to-end against local loopback fixture."""
    out_dir.mkdir(parents=True, exist_ok=True)
    effective_run_id = run_id or f"backend_offline_{uuid4().hex[:8]}"
    with SyntheticBackendServer() as fixture:
        config = HarnessConfig(
            log_dir=out_dir,
            policy=PolicyConfig(allowed_hosts=(fixture.authority,)),
        )
        harness = Harness(
            config,
            model=BackendAcceptanceOfflineModel(fixture.base_url),
            use_http_proxy=True,
        )
        summary = _execute_acceptance_run(
            out_dir=out_dir,
            fixture=fixture,
            harness=harness,
            run_id=effective_run_id,
            max_rounds=4,
            max_intents_per_round=2,
            max_total_intents=4,
            max_total_steps=16,
            max_total_tool_calls=12,
            bind_extra_proxy_snapshot=True,
        )
        summary["mode"] = "offline"
        return summary


def run_live_smoke(
    out_dir: Path,
    *,
    provider_file: Path | None = None,
    run_id: str | None = None,
    model: ModelClient | None = None,
    total_deadline_s: float = 180.0,
) -> dict[str, Any]:
    """Run bounded live-model smoke solely against the local synthetic loopback target."""
    probe, model_cfg = inspect_live_provider(provider_file=provider_file, probe=model is None)
    if not probe.available or model_cfg is None:
        return {
            "mode": "live",
            "live_status": "unavailable",
            "provider": probe.to_safe_dict(),
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    effective_run_id = run_id or f"backend_live_{uuid4().hex[:8]}"
    capturing_sdk: _MetadataCapturingOpenAI | None = None
    sdk_client: openai.OpenAI | None = None
    live_model: ModelClient
    planner_model: ModelClient | None = None
    if model is not None:
        live_model = model
    else:
        sdk_client = openai.OpenAI(
            base_url=model_cfg.base_url,
            api_key=model_cfg.api_key,
            timeout=model_cfg.timeout_s,
            max_retries=0,
        )
        capturing_sdk = _MetadataCapturingOpenAI(
            sdk_client,
            model_cfg,
            deadline_monotonic=time.monotonic() + total_deadline_s,
        )
        live_model = OpenAICompatClient(model_cfg, client=capturing_sdk)
        planner_model = OpenAICompatClient(
            model_cfg,
            client=capturing_sdk,
            response_format={"type": "json_object"},
        )

    safe_provider = probe.to_safe_dict()
    if planner_model is not None:
        safe_provider["effective_config"] = {
            **dict(safe_provider.get("effective_config", {})),
            "planner_response_format": "json_object",
            "worker_response_format": "none",
        }

    with SyntheticBackendServer() as fixture:
        config = HarnessConfig(
            model=model_cfg,
            log_dir=out_dir,
            loop=LoopLimits(max_steps=6, max_tool_calls=6),
            policy=PolicyConfig(allowed_hosts=(fixture.authority,)),
        )
        harness = Harness(config, model=live_model, use_http_proxy=True)
        try:
            summary = _execute_acceptance_run(
                out_dir=out_dir,
                fixture=fixture,
                harness=harness,
                run_id=effective_run_id,
                max_rounds=4,
                max_intents_per_round=1,
                max_total_intents=3,
                max_total_steps=20,
                max_total_tool_calls=16,
                bind_extra_proxy_snapshot=False,
                wait_timeout_s=total_deadline_s,
                diagnostics_provider=capturing_sdk,
                planner_model=planner_model,
                objective=(
                    f"Round 1: inspect {fixture.base_url}/ with http_request and http_extract "
                    "to discover endpoints. "
                    "Round 2: using Round 1 feedback, inspect a discovered endpoint such as "
                    f"{fixture.base_url}/api/items?id=1 and record a finding with report_finding "
                    "if appropriate. "
                    "Round 3: once the discovered endpoint is inspected, complete and stop."
                ),
            )
            summary["mode"] = "live"
            secrets_leaked = not (
                summary.get("traffic", {}).get("secrets_masked") is True
                and summary.get("server", {}).get("secrets_masked") is True
            )
            is_fully_verified = bool(
                summary.get("planner_completed")
                and summary.get("round2_feedback_with_prior_summaries")
                and summary.get("second_endpoint_observed")
                and summary.get("multi_round_feedback_verified")
                and not secrets_leaked
            )
            if is_fully_verified:
                summary["live_status"] = "ok"
            elif secrets_leaked:
                summary["live_status"] = "failed:secrets_not_masked"
            elif summary.get("status") == "completed":
                stop_reason = summary.get("stop_reason") or "unknown"
                summary["live_status"] = f"incomplete:{stop_reason}"
            else:
                stop_reason = summary.get("stop_reason") or "unknown"
                summary["live_status"] = f"finished:{summary['status']}:{stop_reason}"
            summary["provider"] = safe_provider
            return summary
        except Exception as exc:
            return {
                "mode": "live",
                "live_status": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "provider": safe_provider,
                "model_diagnostics": capturing_sdk.records() if capturing_sdk is not None else [],
            }
        finally:
            # The SDK client is created here, so its connection pool is released here.
            if sdk_client is not None:
                sdk_client.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Run bounded live provider smoke.")
    parser.add_argument(
        "--provider-file",
        type=Path,
        default=None,
        help="Optional provider-1 JSON config for --live mode.",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("/tmp/harness-backend-demo"))
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.live:
        summary = run_live_smoke(args.out_dir, provider_file=args.provider_file)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0 if summary.get("live_status") == "ok" else 1

    summary = run_offline_acceptance(args.out_dir)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary.get("completed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
