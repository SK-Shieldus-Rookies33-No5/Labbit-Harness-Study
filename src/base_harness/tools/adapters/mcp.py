"""Concrete scoped MCP JSON-RPC 2.0 ToolSpec adapter and stdio transport."""

from __future__ import annotations

import contextlib
import json
import os
import select
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any, Protocol, runtime_checkable

from jsonschema import Draft202012Validator

from base_harness.errors import ToolRegistrationError
from base_harness.types import ToolContext, ToolOutput, ToolSpec, freeze_mapping, redact_event_data

from .shell import (
    _FORBIDDEN_ARG_CHARS,
    _build_isolated_env,
    _terminate_and_reap,
    _truncate_text,
    _validate_positive_float,
    _validate_tool_name,
)

_MAX_SKIPPED_NOTIFICATIONS = 16


class MCPProtocolError(RuntimeError):
    """Raised when an MCP server returns a JSON-RPC error or malformed protocol frame."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"MCP JSON-RPC error {code}: {message}")
        self.code = code
        self.message = message
        self.data = data


def _normalize_schema(
    raw_schema: object,
    *,
    tool_name: str,
    url_params: tuple[str, ...],
    path_params: tuple[str, ...],
) -> dict[str, Any]:
    if not isinstance(raw_schema, Mapping):
        raise ToolRegistrationError(f"MCP tool {tool_name!r} schema must be a mapping")
    schema = dict(raw_schema)
    if schema.get("type") != "object":
        raise ToolRegistrationError(f"MCP tool {tool_name!r} schema must have type 'object'")
    if "additionalProperties" not in schema:
        schema["additionalProperties"] = False
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        raise ToolRegistrationError(f"invalid schema for MCP tool {tool_name!r}: {exc}") from exc

    properties = schema.get("properties", {})
    if not isinstance(properties, Mapping):
        raise ToolRegistrationError(f"MCP tool {tool_name!r} properties must be a mapping")
    for param in (*url_params, *path_params):
        if param not in properties:
            raise ToolRegistrationError(
                f"MCP tool {tool_name!r} scope parameter {param!r} is not declared in properties"
            )
    return schema


@dataclass(frozen=True, slots=True)
class MCPToolPolicy:
    """Explicit host-side policy and schema contract for an allowlisted MCP tool."""

    name: str
    alias: str = ""
    description: str = ""
    parameters: Mapping[str, Any] | None = None
    mutating: bool = False
    url_params: tuple[str, ...] = ()
    path_params: tuple[str, ...] = ()
    timeout_s: float | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ToolRegistrationError("MCPToolPolicy name must be a non-empty string")
        if any(ch in self.name for ch in _FORBIDDEN_ARG_CHARS):
            raise ToolRegistrationError("MCPToolPolicy name contains control characters")
        if self.alias:
            _validate_tool_name(self.alias, label="MCP tool alias")
        if not isinstance(self.description, str):
            raise ToolRegistrationError("MCPToolPolicy description must be a string")
        for param in (*self.url_params, *self.path_params):
            if not isinstance(param, str) or not param.strip():
                raise ToolRegistrationError("MCPToolPolicy scope parameter names must be non-empty")
        if self.timeout_s is not None:
            object.__setattr__(
                self,
                "timeout_s",
                _validate_positive_float(self.timeout_s, label="MCPToolPolicy timeout_s"),
            )
        if self.parameters is not None:
            normalized = _normalize_schema(
                self.parameters,
                tool_name=self.alias or self.name,
                url_params=self.url_params,
                path_params=self.path_params,
            )
            object.__setattr__(self, "parameters", freeze_mapping(normalized))


@runtime_checkable
class MCPTransport(Protocol):
    """Minimal JSON-RPC transport boundary for MCPAdapter."""

    @property
    def closed(self) -> bool: ...

    def request(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> Mapping[str, Any]: ...

    def notify(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> None: ...

    def close(self) -> None: ...


class MCPStdioTransport:
    """Bounded stdio JSON-RPC 2.0 transport with process-group isolation and reap-on-close."""

    def __init__(
        self,
        *,
        command: Sequence[str | Path],
        working_dir: str | Path,
        env: Mapping[str, str] | None = None,
        timeout_s: float = 5.0,
        cleanup_grace_s: float = 2.0,
        max_message_bytes: int = 65_536,
    ) -> None:
        if not command:
            raise ToolRegistrationError("MCP command must not be empty")
        raw_exe = command[0]
        if not isinstance(raw_exe, (str, Path)) or not str(raw_exe).strip():
            raise ToolRegistrationError("MCP command executable must be a valid path")
        resolved_exe = Path(raw_exe).expanduser().resolve()
        if not resolved_exe.is_file():
            raise ToolRegistrationError(f"MCP executable does not exist: {resolved_exe}")

        argv: list[str] = [str(resolved_exe)]
        for arg in command[1:]:
            if not isinstance(arg, (str, Path)):
                raise ToolRegistrationError("MCP command arguments must be strings or paths")
            text = str(arg)
            if not text or any(ch in text for ch in _FORBIDDEN_ARG_CHARS):
                raise ToolRegistrationError(
                    "MCP command argument is empty or contains control chars"
                )
            argv.append(text)

        resolved_wd = Path(working_dir).expanduser().resolve()
        if not resolved_wd.is_dir():
            raise ToolRegistrationError(
                f"MCP working_dir is not an existing directory: {resolved_wd}"
            )

        if (
            isinstance(max_message_bytes, bool)
            or not isinstance(max_message_bytes, int)
            or max_message_bytes < 1024
            or max_message_bytes > 1_048_576
        ):
            raise ToolRegistrationError("max_message_bytes must be between 1024 and 1048576")

        self._command = tuple(argv)
        self._working_dir = resolved_wd
        self._env = _build_isolated_env(env)
        self._timeout_s = _validate_positive_float(timeout_s, label="timeout_s")
        self._cleanup_grace_s = _validate_positive_float(
            cleanup_grace_s, label="cleanup_grace_s"
        )
        self._max_message_bytes = max_message_bytes
        self._state_lock = Lock()
        self._io_lock = Lock()
        self._closed = False
        self._process: subprocess.Popen[bytes] | None = None
        self._next_id = 1
        self._read_buffer = bytearray()

    @property
    def closed(self) -> bool:
        with self._state_lock:
            return self._closed

    @property
    def pid(self) -> int | None:
        with self._state_lock:
            if self._process is None or self._process.poll() is not None:
                return None
            return self._process.pid

    def __enter__(self) -> MCPStdioTransport:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _close_streams(process: subprocess.Popen[bytes]) -> None:
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()

    def _kill_process_io_locked(self, target: subprocess.Popen[bytes] | None = None) -> None:
        """Terminate process and close streams when caller already holds _io_lock."""
        with self._state_lock:
            if target is not None and self._process is not target:
                proc = target
            else:
                proc = self._process
                self._process = None
        self._read_buffer.clear()
        if proc is None:
            return
        self._close_streams(proc)
        _terminate_and_reap(proc, self._cleanup_grace_s)

    def close(self) -> None:
        with self._state_lock:
            self._closed = True
            proc = self._process
            self._process = None
        if proc is not None:
            # Kill the child group first so any blocked select/write/read wakes with EOF/EPIPE
            # before acquiring _io_lock to close parent pipe file descriptors safely.
            _terminate_and_reap(proc, self._cleanup_grace_s)
        with self._io_lock:
            self._read_buffer.clear()
            if proc is not None:
                self._close_streams(proc)

    def _ensure_process_io_locked(self) -> subprocess.Popen[bytes]:
        with self._state_lock:
            if self._closed:
                raise RuntimeError("MCP stdio transport is closed")
            existing = self._process
        if existing is not None:
            if existing.poll() is None:
                return existing
            self._kill_process_io_locked(existing)

        self._read_buffer.clear()
        process = subprocess.Popen(
            list(self._command),
            cwd=str(self._working_dir),
            env=dict(self._env),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            start_new_session=True,
            shell=False,
            close_fds=True,
        )
        assert process.stdin is not None and process.stdout is not None
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)
        with self._state_lock:
            if self._closed:
                self._close_streams(process)
                _terminate_and_reap(process, self._cleanup_grace_s)
                raise RuntimeError("MCP stdio transport is closed")
            self._process = process
        return process

    def _write_message_io_locked(
        self,
        process: subprocess.Popen[bytes],
        payload: dict[str, Any],
        *,
        deadline: float,
        method: str,
    ) -> None:
        if process.stdin is None:
            raise RuntimeError("MCP server stdin is unavailable")
        encoded = (
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        if len(encoded) > self._max_message_bytes:
            raise ValueError(
                f"MCP outbound message size {len(encoded)} exceeds "
                f"max_message_bytes={self._max_message_bytes}"
            )

        fd = process.stdin.fileno()
        view = memoryview(encoded)
        offset = 0
        while offset < len(view):
            if self.closed:
                self._kill_process_io_locked(process)
                raise RuntimeError("MCP stdio transport is closed")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._kill_process_io_locked(process)
                raise TimeoutError(f"MCP transport timed out writing {method!r}")
            try:
                _, writable, _ = select.select([], [fd], [], min(0.05, remaining))
            except (OSError, ValueError) as exc:
                self._kill_process_io_locked(process)
                raise RuntimeError(f"failed waiting to write to MCP server: {exc}") from exc
            if not writable:
                continue
            try:
                written = os.write(fd, view[offset:])
            except BlockingIOError:
                continue
            except OSError as exc:
                self._kill_process_io_locked(process)
                raise RuntimeError(f"failed writing to MCP server: {exc}") from exc
            if written == 0:
                self._kill_process_io_locked(process)
                raise RuntimeError("MCP server closed stdin")
            offset += written

    def _read_line_io_locked(
        self,
        process: subprocess.Popen[bytes],
        *,
        deadline: float,
        method: str,
    ) -> bytes:
        if process.stdout is None:
            raise RuntimeError("MCP server stdout is unavailable")
        fd = process.stdout.fileno()

        while True:
            newline_idx = self._read_buffer.find(b"\n")
            if newline_idx != -1:
                if newline_idx > self._max_message_bytes:
                    self._kill_process_io_locked(process)
                    raise RuntimeError(
                        f"MCP message exceeded max_message_bytes={self._max_message_bytes}"
                    )
                line = bytes(self._read_buffer[:newline_idx]).rstrip(b"\r")
                del self._read_buffer[: newline_idx + 1]
                return line

            if len(self._read_buffer) > self._max_message_bytes:
                self._kill_process_io_locked(process)
                raise RuntimeError(
                    f"MCP message exceeded max_message_bytes={self._max_message_bytes}"
                )

            if self.closed:
                self._kill_process_io_locked(process)
                raise RuntimeError("MCP stdio transport is closed")

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._kill_process_io_locked(process)
                raise TimeoutError(f"MCP transport timed out waiting for {method!r}")

            try:
                ready, _, _ = select.select([fd], [], [], min(0.05, remaining))
            except (OSError, ValueError) as exc:
                self._kill_process_io_locked(process)
                raise RuntimeError(f"failed waiting on MCP server stdout: {exc}") from exc
            if not ready:
                continue

            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue
            except OSError as exc:
                self._kill_process_io_locked(process)
                raise RuntimeError(f"failed reading from MCP server: {exc}") from exc
            if not chunk:
                self._kill_process_io_locked(process)
                raise RuntimeError(f"MCP server closed stdout before responding to {method!r}")
            self._read_buffer.extend(chunk)

    def notify(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> None:
        if not isinstance(method, str) or not method.strip():
            raise ValueError("MCP notification method must be a non-empty string")
        effective_timeout = self._timeout_s
        if timeout_s is not None:
            effective_timeout = min(
                effective_timeout,
                _validate_positive_float(timeout_s, label="timeout_s"),
            )
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = dict(params)
        deadline = time.monotonic() + effective_timeout
        with self._io_lock:
            process = self._ensure_process_io_locked()
            self._write_message_io_locked(process, payload, deadline=deadline, method=method)

    def request(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> Mapping[str, Any]:
        if not isinstance(method, str) or not method.strip():
            raise ValueError("MCP request method must be a non-empty string")
        effective_timeout = self._timeout_s
        if timeout_s is not None:
            effective_timeout = min(
                effective_timeout,
                _validate_positive_float(timeout_s, label="timeout_s"),
            )

        deadline = time.monotonic() + effective_timeout
        with self._io_lock:
            process = self._ensure_process_io_locked()
            with self._state_lock:
                request_id = self._next_id
                self._next_id += 1
            payload: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
            }
            if params is not None:
                payload["params"] = dict(params)
            self._write_message_io_locked(process, payload, deadline=deadline, method=method)

            skipped = 0
            while True:
                raw_line = self._read_line_io_locked(process, deadline=deadline, method=method)
                if not raw_line.strip():
                    continue
                try:
                    msg = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._kill_process_io_locked(process)
                    raise MCPProtocolError(-32700, f"invalid JSON from MCP server: {exc}") from exc

                if not isinstance(msg, Mapping) or msg.get("jsonrpc") != "2.0":
                    self._kill_process_io_locked(process)
                    raise MCPProtocolError(-32600, "invalid JSON-RPC 2.0 envelope from MCP server")

                if "id" not in msg or (msg.get("id") is None and "method" in msg):
                    skipped += 1
                    if skipped > _MAX_SKIPPED_NOTIFICATIONS:
                        self._kill_process_io_locked(process)
                        raise MCPProtocolError(
                            -32603, "MCP server exceeded notification limit before replying"
                        )
                    continue

                if msg.get("id") != request_id:
                    self._kill_process_io_locked(process)
                    raise MCPProtocolError(
                        -32603,
                        f"unexpected JSON-RPC response id {msg.get('id')!r} "
                        f"(expected {request_id!r})",
                    )

                if "error" in msg and msg["error"] is not None:
                    err = msg["error"]
                    if isinstance(err, Mapping):
                        code = int(err.get("code", -32603))
                        err_msg = str(err.get("message", "unknown MCP error"))
                        raise MCPProtocolError(code, err_msg, err.get("data"))
                    raise MCPProtocolError(-32603, str(err))

                result = msg.get("result")
                if not isinstance(result, Mapping):
                    raise MCPProtocolError(-32603, "MCP response result must be a JSON object")
                return dict(result)


class MCPAdapter:
    """Scoped MCP adapter exposing allowlisted JSON-RPC tools as ToolSpec instances."""

    def __init__(
        self,
        transport: MCPTransport,
        *,
        allowed_tools: Sequence[MCPToolPolicy],
        tool_prefix: str = "mcp_",
        timeout_s: float = 5.0,
        cleanup_grace_s: float = 2.0,
        max_output_chars: int = 16_000,
        protocol_version: str = "2024-11-05",
    ) -> None:
        if not isinstance(transport, MCPTransport):
            raise ToolRegistrationError("transport must implement MCPTransport")
        if not allowed_tools:
            raise ToolRegistrationError("allowed_tools must not be empty")
        if not isinstance(tool_prefix, str):
            raise ToolRegistrationError("tool_prefix must be a string")
        if not isinstance(protocol_version, str) or not protocol_version.strip():
            raise ToolRegistrationError("protocol_version must be a non-empty string")
        if (
            isinstance(max_output_chars, bool)
            or not isinstance(max_output_chars, int)
            or max_output_chars < 1
        ):
            raise ToolRegistrationError("max_output_chars must be >= 1")

        seen_remote: set[str] = set()
        seen_local: set[str] = set()
        policies: list[MCPToolPolicy] = []
        for policy in allowed_tools:
            if not isinstance(policy, MCPToolPolicy):
                raise ToolRegistrationError("allowed_tools entries must be MCPToolPolicy")
            if policy.name in seen_remote:
                raise ToolRegistrationError(f"duplicate MCP remote tool policy: {policy.name!r}")
            local_name = policy.alias or f"{tool_prefix}{policy.name}"
            _validate_tool_name(local_name, label="MCP local tool name")
            if local_name in seen_local:
                raise ToolRegistrationError(f"duplicate MCP local tool name: {local_name!r}")
            seen_remote.add(policy.name)
            seen_local.add(local_name)
            policies.append(policy)

        self._transport = transport
        self._policies = tuple(policies)
        self._tool_prefix = tool_prefix
        self._timeout_s = _validate_positive_float(timeout_s, label="timeout_s")
        self._cleanup_grace_s = _validate_positive_float(
            cleanup_grace_s, label="cleanup_grace_s"
        )
        self._max_output_chars = max_output_chars
        self._protocol_version = protocol_version.strip()
        self._state_lock = Lock()
        self._init_lock = Lock()
        self._closed = False
        self._initialized = False
        self._server_info: Mapping[str, Any] = freeze_mapping({})

    @property
    def closed(self) -> bool:
        with self._state_lock:
            return self._closed or self._transport.closed

    def __enter__(self) -> MCPAdapter:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        with self._state_lock:
            self._closed = True
        self._transport.close()

    def initialize(self) -> Mapping[str, Any]:
        with self._init_lock:
            if self.closed:
                raise RuntimeError("MCP adapter is closed")
            with self._state_lock:
                if self._initialized:
                    return self._server_info
            response = self._transport.request(
                "initialize",
                {
                    "protocolVersion": self._protocol_version,
                    "capabilities": {},
                    "clientInfo": {"name": "base-harness", "version": "0.1.0"},
                },
                timeout_s=self._timeout_s,
            )
            self._transport.notify("notifications/initialized", {}, timeout_s=self._timeout_s)
            frozen = freeze_mapping(dict(response))
            with self._state_lock:
                self._server_info = frozen
                self._initialized = True
                return self._server_info

    def _local_name(self, policy: MCPToolPolicy) -> str:
        return policy.alias or f"{self._tool_prefix}{policy.name}"

    def _serialize_result(
        self,
        *,
        local_name: str,
        remote_name: str,
        raw_result: Mapping[str, Any],
    ) -> ToolOutput:
        is_error = bool(raw_result.get("isError", False))
        text_parts: list[str] = []
        raw_content = raw_result.get("content", ())
        if isinstance(raw_content, (list, tuple)):
            for block in raw_content:
                if isinstance(block, Mapping):
                    if isinstance(block.get("text"), str):
                        text_parts.append(block["text"])
                    else:
                        text_parts.append(json.dumps(dict(block), ensure_ascii=False))
                else:
                    text_parts.append(str(block))
        elif raw_content:
            text_parts.append(str(raw_content))

        combined_text = "\n".join(text_parts)
        structured = raw_result.get("structuredContent")

        payload: dict[str, Any] = {
            "tool": local_name,
            "remote_tool": remote_name,
            "is_error": is_error,
            "text": combined_text,
        }
        if structured is not None:
            payload["structured"] = structured

        safe = redact_event_data(payload, max_str_chars=max(400, self._max_output_chars))
        encoded = json.dumps(safe, ensure_ascii=False)
        if len(encoded) > self._max_output_chars:
            if isinstance(safe.get("text"), str):
                safe["text"], truncated = _truncate_text(
                    safe["text"], max(64, self._max_output_chars // 2)
                )
                safe["truncated"] = truncated
            if "structured" in safe:
                serialized_struct = json.dumps(safe["structured"], ensure_ascii=False)
                if len(serialized_struct) > max(64, self._max_output_chars // 4):
                    safe["structured"], _ = _truncate_text(
                        serialized_struct, max(64, self._max_output_chars // 4)
                    )
                    safe["truncated"] = True
            encoded = json.dumps(safe, ensure_ascii=False)
            if len(encoded) > self._max_output_chars:
                encoded, _ = _truncate_text(encoded, self._max_output_chars)

        return ToolOutput(encoded, is_error=is_error)

    def call_tool(
        self,
        policy: MCPToolPolicy,
        arguments: Mapping[str, Any],
        *,
        timeout_s: float | None = None,
    ) -> ToolOutput:
        if self.closed:
            return ToolOutput("MCP adapter is closed", is_error=True)

        effective_timeout = policy.timeout_s if policy.timeout_s is not None else self._timeout_s
        if timeout_s is not None:
            effective_timeout = min(
                effective_timeout,
                _validate_positive_float(timeout_s, label="timeout_s"),
            )

        local_name = self._local_name(policy)
        try:
            self.initialize()
            result = self._transport.request(
                "tools/call",
                {"name": policy.name, "arguments": dict(arguments)},
                timeout_s=effective_timeout,
            )
        except (TimeoutError, MCPProtocolError, RuntimeError, OSError, ValueError) as exc:
            return ToolOutput(f"MCP call {local_name!r} failed: {exc}", is_error=True)

        return self._serialize_result(
            local_name=local_name,
            remote_name=policy.name,
            raw_result=result,
        )

    def tool_specs(self) -> tuple[ToolSpec, ...]:
        self.initialize()
        listing = self._transport.request("tools/list", {}, timeout_s=self._timeout_s)
        raw_tools = listing.get("tools")
        if not isinstance(raw_tools, list):
            raise ToolRegistrationError("MCP tools/list response missing 'tools' list")

        remote_by_name: dict[str, Mapping[str, Any]] = {}
        for item in raw_tools:
            if isinstance(item, Mapping) and isinstance(item.get("name"), str):
                remote_by_name[item["name"]] = item

        specs: list[ToolSpec] = []
        for policy in self._policies:
            if policy.name not in remote_by_name:
                raise ToolRegistrationError(
                    f"allowlisted MCP tool {policy.name!r} was not returned by tools/list"
                )
            remote = remote_by_name[policy.name]
            local_name = self._local_name(policy)
            raw_schema = (
                dict(policy.parameters)
                if policy.parameters is not None
                else remote.get("inputSchema")
            )
            schema = _normalize_schema(
                raw_schema,
                tool_name=local_name,
                url_params=policy.url_params,
                path_params=policy.path_params,
            )
            description = (
                policy.description.strip()
                or str(remote.get("description") or "").strip()
                or f"Execute allowlisted MCP tool {policy.name}."
            )
            base_timeout = policy.timeout_s if policy.timeout_s is not None else self._timeout_s

            def _make_handler(bound_policy: MCPToolPolicy, bound_timeout: float):
                def _handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
                    ctx_timeout = bound_timeout
                    if context.timeout_s > self._cleanup_grace_s:
                        ctx_timeout = min(bound_timeout, context.timeout_s - self._cleanup_grace_s)
                    elif context.timeout_s > 0:
                        ctx_timeout = min(bound_timeout, context.timeout_s)
                    return self.call_tool(bound_policy, arguments, timeout_s=ctx_timeout)

                return _handler

            specs.append(
                ToolSpec(
                    name=local_name,
                    description=description,
                    parameters=schema,
                    handler=_make_handler(policy, base_timeout),
                    mutating=policy.mutating,
                    timeout_s=base_timeout + self._cleanup_grace_s,
                    url_params=policy.url_params,
                    path_params=policy.path_params,
                )
            )
        return tuple(specs)
