"""Scoped opt-in shell ToolSpec adapter without shell=True."""

from __future__ import annotations

import contextlib
import json
import os
import re
import select
import signal
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any

from base_harness.errors import ToolRegistrationError
from base_harness.types import ToolContext, ToolOutput, ToolSpec, freeze_mapping, redact_event_data

_TOOL_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SECRET_ENV_KEY_RE = re.compile(
    r"(?:passw(?:or)?d|secret|token|api[_-]?key|auth|cookie|credential)",
    re.IGNORECASE,
)
_BASE_SAFE_ENV: dict[str, str] = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
}
_FORBIDDEN_ARG_CHARS = ("\x00", "\r", "\n")


def _validate_tool_name(name: str, *, label: str = "tool name") -> None:
    if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
        raise ToolRegistrationError(f"invalid {label}: {name!r}")


def _validate_arg_token(token: object, *, label: str = "argument") -> str:
    if not isinstance(token, str) or not token:
        raise ToolRegistrationError(f"{label} must be a non-empty string")
    if any(ch in token for ch in _FORBIDDEN_ARG_CHARS):
        raise ToolRegistrationError(f"{label} contains forbidden control characters")
    return token


def _validate_positive_float(value: float, *, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ToolRegistrationError(f"{label} must be > 0")
    return float(value)


def _truncate_text(text: str, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    suffix = "... [truncated]"
    if max_chars <= len(suffix):
        return text[:max_chars], True
    return text[: max_chars - len(suffix)] + suffix, True


def _pgid_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _terminate_and_reap(process: subprocess.Popen[bytes], grace_s: float) -> int | None:
    pgid = process.pid
    if process.poll() is not None and not _pgid_alive(pgid):
        return process.returncode

    half_grace = max(0.05, grace_s / 2.0)
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except (PermissionError, OSError):
        if process.poll() is None:
            with contextlib.suppress(OSError):
                process.terminate()

    term_deadline = time.monotonic() + half_grace
    while time.monotonic() < term_deadline:
        if process.poll() is not None and not _pgid_alive(pgid):
            return process.returncode
        time.sleep(0.01)

    if process.poll() is None or _pgid_alive(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except (PermissionError, OSError):
            if process.poll() is None:
                with contextlib.suppress(OSError):
                    process.kill()

        kill_deadline = time.monotonic() + max(0.1, grace_s)
        while time.monotonic() < kill_deadline:
            if process.poll() is not None and not _pgid_alive(pgid):
                return process.returncode
            time.sleep(0.01)

    with contextlib.suppress(subprocess.TimeoutExpired):
        return process.wait(timeout=0.05)
    return process.poll()


def _build_isolated_env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    merged = dict(_BASE_SAFE_ENV)
    if env is not None:
        if not isinstance(env, Mapping):
            raise ToolRegistrationError("env must be a mapping of string keys and values")
        for key, value in env.items():
            if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
                raise ToolRegistrationError(f"invalid environment variable name: {key!r}")
            if _SECRET_ENV_KEY_RE.search(key):
                raise ToolRegistrationError(
                    f"secret-bearing environment variable is not allowed: {key!r}"
                )
            if not isinstance(value, str) or "\x00" in value:
                raise ToolRegistrationError(f"invalid environment value for {key!r}")
            merged[key] = value
    return freeze_mapping(merged)


@dataclass(frozen=True, slots=True)
class ShellCommandSpec:
    """Explicit opt-in allowlisted command specification (never uses a shell)."""

    name: str
    executable: str | Path
    fixed_args: tuple[str, ...] = ()
    allowed_args: tuple[str, ...] = ()
    allow_extra_args: bool = False
    arg_pattern: str | None = None
    max_args: int = 16
    mutating: bool = False
    description: str = ""

    def __post_init__(self) -> None:
        _validate_tool_name(self.name, label="command name")
        if not isinstance(self.executable, (str, Path)) or not str(self.executable).strip():
            raise ToolRegistrationError(f"command {self.name!r} executable must be a valid path")
        resolved = Path(self.executable).expanduser().resolve()
        if not resolved.is_file():
            raise ToolRegistrationError(
                f"command {self.name!r} executable does not exist: {resolved}"
            )
        object.__setattr__(self, "executable", resolved)

        fixed = tuple(
            _validate_arg_token(token, label=f"fixed_args for {self.name!r}")
            for token in self.fixed_args
        )
        allowed = tuple(
            _validate_arg_token(token, label=f"allowed_args for {self.name!r}")
            for token in self.allowed_args
        )
        object.__setattr__(self, "fixed_args", fixed)
        object.__setattr__(self, "allowed_args", allowed)

        if (
            isinstance(self.max_args, bool)
            or not isinstance(self.max_args, int)
            or self.max_args < 0
            or self.max_args > 64
        ):
            raise ToolRegistrationError(
                f"max_args for {self.name!r} must be an integer between 0 and 64"
            )
        if self.arg_pattern is not None:
            if not isinstance(self.arg_pattern, str) or not self.arg_pattern:
                raise ToolRegistrationError(f"arg_pattern for {self.name!r} must be non-empty")
            try:
                re.compile(self.arg_pattern)
            except re.error as exc:
                raise ToolRegistrationError(
                    f"invalid arg_pattern for {self.name!r}: {exc}"
                ) from exc

    @property
    def resolved_executable(self) -> Path:
        return Path(self.executable)


@dataclass(frozen=True, slots=True)
class ShellExecutionResult:
    """Bounded result of a single isolated command execution."""

    command: str
    argv: tuple[str, ...]
    cwd: str
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    duration_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "argv": list(self.argv),
            "cwd": self.cwd,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "duration_ms": self.duration_ms,
        }


class ShellAdapter:
    """Scoped allowlisted subprocess adapter with process-group isolation and explicit close."""

    def __init__(
        self,
        *,
        allowed_commands: Sequence[ShellCommandSpec],
        working_dir: str | Path,
        allowed_working_dirs: Sequence[str | Path] = (),
        env: Mapping[str, str] | None = None,
        timeout_s: float = 10.0,
        cleanup_grace_s: float = 2.0,
        max_output_bytes: int = 32_768,
        tool_name: str = "shell_exec",
        description: str = (
            "Execute an allowlisted local command without a shell inside the "
            "restricted working directory."
        ),
        mutating: bool | None = None,
    ) -> None:
        if not allowed_commands:
            raise ToolRegistrationError("allowed_commands must not be empty")
        _validate_tool_name(tool_name)

        commands: dict[str, ShellCommandSpec] = {}
        for spec in allowed_commands:
            if not isinstance(spec, ShellCommandSpec):
                raise ToolRegistrationError("allowed_commands entries must be ShellCommandSpec")
            if spec.name in commands:
                raise ToolRegistrationError(f"duplicate shell command: {spec.name!r}")
            commands[spec.name] = spec

        resolved_wd = Path(working_dir).expanduser().resolve()
        if not resolved_wd.is_dir():
            raise ToolRegistrationError(f"working_dir is not an existing directory: {resolved_wd}")

        if allowed_working_dirs:
            resolved_roots: list[Path] = []
            for entry in allowed_working_dirs:
                root = Path(entry).expanduser().resolve()
                if not root.is_dir():
                    raise ToolRegistrationError(
                        f"allowed_working_dirs entry is not an existing directory: {root}"
                    )
                resolved_roots.append(root)
            allowed_roots = tuple(resolved_roots)
        else:
            allowed_roots = (resolved_wd,)

        if not any(resolved_wd.is_relative_to(root) for root in allowed_roots):
            raise ToolRegistrationError(
                f"working_dir {resolved_wd} must be within allowed_working_dirs"
            )

        if (
            isinstance(max_output_bytes, bool)
            or not isinstance(max_output_bytes, int)
            or max_output_bytes < 1
            or max_output_bytes > 1_048_576
        ):
            raise ToolRegistrationError("max_output_bytes must be between 1 and 1048576")

        any_mutating = any(cmd.mutating for cmd in commands.values())
        if mutating is False and any_mutating:
            raise ToolRegistrationError("mutating=False conflicts with mutating ShellCommandSpec")

        self._commands = commands
        self._working_dir = resolved_wd
        self._allowed_working_dirs = allowed_roots
        self._env = _build_isolated_env(env)
        self._timeout_s = _validate_positive_float(timeout_s, label="timeout_s")
        self._cleanup_grace_s = _validate_positive_float(
            cleanup_grace_s, label="cleanup_grace_s"
        )
        self._max_output_bytes = max_output_bytes
        self._tool_name = tool_name
        self._description = description.strip() or "Execute an allowlisted local command."
        self._mutating = any_mutating if mutating is None else bool(mutating)
        self._lock = Lock()
        self._closed = False
        self._active_processes: set[subprocess.Popen[bytes]] = set()

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    @property
    def working_dir(self) -> Path:
        return self._working_dir

    @property
    def allowed_working_dirs(self) -> tuple[Path, ...]:
        return self._allowed_working_dirs

    @property
    def env(self) -> Mapping[str, str]:
        return self._env

    def __enter__(self) -> ShellAdapter:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            active = list(self._active_processes)
        for process in active:
            _terminate_and_reap(process, self._cleanup_grace_s)
        with self._lock:
            for process in active:
                self._active_processes.discard(process)

    def _resolve_cwd(self, raw_cwd: object) -> Path:
        if raw_cwd is None:
            return self._working_dir
        if not isinstance(raw_cwd, str) or not raw_cwd.strip():
            raise ValueError("cwd must be a non-empty directory path")
        candidate = Path(raw_cwd).expanduser()
        if not candidate.is_absolute():
            candidate = self._working_dir / candidate
        resolved = candidate.resolve()
        if not resolved.is_dir():
            raise ValueError(f"cwd does not exist or is not a directory: {resolved}")
        if not any(resolved.is_relative_to(root) for root in self._allowed_working_dirs):
            raise ValueError(f"cwd is outside allowed_working_dirs: {resolved}")
        return resolved

    def _validate_command_and_args(
        self, command_name: object, raw_args: object
    ) -> tuple[ShellCommandSpec, list[str]]:
        if not isinstance(command_name, str) or command_name not in self._commands:
            raise ValueError(f"command {command_name!r} is not allowlisted")
        spec = self._commands[command_name]
        if raw_args is None:
            args_list: list[str] = []
        elif isinstance(raw_args, (list, tuple)):
            args_list = list(raw_args)
        else:
            raise ValueError("args must be an array of strings")

        if len(args_list) > spec.max_args:
            raise ValueError(f"args count {len(args_list)} exceeds max_args={spec.max_args}")

        validated: list[str] = []
        pattern = re.compile(spec.arg_pattern) if spec.arg_pattern is not None else None
        for token in args_list:
            if not isinstance(token, str) or not token:
                raise ValueError("every argument must be a non-empty string")
            if any(ch in token for ch in _FORBIDDEN_ARG_CHARS):
                raise ValueError("argument contains forbidden control characters")
            if not spec.allow_extra_args:
                if token not in spec.allowed_args:
                    raise ValueError(f"argument {token!r} is not in allowlist for {spec.name!r}")
            elif pattern is not None and not pattern.fullmatch(token):
                raise ValueError(f"argument {token!r} does not match allowed pattern")
            validated.append(token)
        return spec, validated

    def run_command(
        self,
        command_name: str,
        args: Sequence[str] = (),
        *,
        cwd: str | None = None,
        timeout_s: float | None = None,
    ) -> ShellExecutionResult:
        if self.closed:
            raise RuntimeError("shell adapter is closed")
        spec, validated_args = self._validate_command_and_args(command_name, list(args))
        resolved_cwd = self._resolve_cwd(cwd)

        effective_timeout = self._timeout_s
        if timeout_s is not None:
            effective_timeout = min(
                effective_timeout,
                _validate_positive_float(timeout_s, label="timeout_s"),
            )

        argv = (str(spec.resolved_executable), *spec.fixed_args, *validated_args)
        started = time.monotonic()
        timed_out = False
        exit_code: int | None = None

        process: subprocess.Popen[bytes] | None = None
        with self._lock:
            if self._closed:
                raise RuntimeError("shell adapter is closed")
            process = subprocess.Popen(
                list(argv),
                cwd=str(resolved_cwd),
                env=dict(self._env),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                shell=False,
                close_fds=True,
            )
            self._active_processes.add(process)

        assert process.stdout is not None and process.stderr is not None
        stdout_fd = process.stdout.fileno()
        stderr_fd = process.stderr.fileno()
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)

        buffers: dict[int, bytearray] = {stdout_fd: bytearray(), stderr_fd: bytearray()}
        truncated_flags: dict[int, bool] = {stdout_fd: False, stderr_fd: False}
        open_fds: set[int] = {stdout_fd, stderr_fd}

        def drain_ready(*, wait_timeout: float) -> bool:
            if not open_fds:
                return False
            try:
                ready, _, _ = select.select(list(open_fds), [], [], max(0.0, wait_timeout))
            except (OSError, ValueError):
                return False
            if not ready:
                return False
            progressed = False
            for fd in ready:
                while True:
                    try:
                        chunk = os.read(fd, 4096)
                    except BlockingIOError:
                        break
                    except OSError:
                        open_fds.discard(fd)
                        break
                    if not chunk:
                        open_fds.discard(fd)
                        break
                    progressed = True
                    buf = buffers[fd]
                    remaining_cap = self._max_output_bytes - len(buf)
                    if remaining_cap > 0:
                        buf.extend(chunk[:remaining_cap])
                    if len(chunk) > remaining_cap:
                        truncated_flags[fd] = True
            return progressed

        try:
            deadline = started + effective_timeout
            while process.poll() is None:
                if self.closed:
                    _terminate_and_reap(process, self._cleanup_grace_s)
                    raise RuntimeError("shell adapter was closed during execution")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    exit_code = _terminate_and_reap(process, self._cleanup_grace_s)
                    break
                if open_fds:
                    drain_ready(wait_timeout=min(0.02, remaining))
                else:
                    time.sleep(min(0.02, remaining))
            if not timed_out:
                exit_code = process.wait(timeout=self._cleanup_grace_s)
                while open_fds and drain_ready(wait_timeout=0.0):
                    pass
        finally:
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()
            _terminate_and_reap(process, self._cleanup_grace_s)
            with self._lock:
                self._active_processes.discard(process)

        stdout_text = bytes(buffers[stdout_fd]).decode("utf-8", errors="replace")
        stderr_text = bytes(buffers[stderr_fd]).decode("utf-8", errors="replace")
        stdout_trunc = truncated_flags[stdout_fd]
        stderr_trunc = truncated_flags[stderr_fd]

        duration_ms = int((time.monotonic() - started) * 1000)
        return ShellExecutionResult(
            command=spec.name,
            argv=argv,
            cwd=str(resolved_cwd),
            exit_code=exit_code,
            stdout=stdout_text,
            stderr=stderr_text,
            timed_out=timed_out,
            truncated=stdout_trunc or stderr_trunc,
            duration_ms=duration_ms,
        )

    def _execute_handler(
        self,
        arguments: dict[str, Any],
        context: ToolContext,
        *,
        fixed_command: str | None = None,
    ) -> ToolOutput:
        if self.closed:
            return ToolOutput("shell adapter is closed", is_error=True)

        command_name = fixed_command if fixed_command is not None else arguments.get("command")
        raw_args = arguments.get("args", [])
        raw_cwd = arguments.get("cwd")

        ctx_timeout = self._timeout_s
        if context.timeout_s > self._cleanup_grace_s:
            ctx_timeout = min(self._timeout_s, context.timeout_s - self._cleanup_grace_s)
        elif context.timeout_s > 0:
            ctx_timeout = min(self._timeout_s, context.timeout_s)

        try:
            result = self.run_command(
                command_name,
                raw_args,
                cwd=raw_cwd,
                timeout_s=ctx_timeout,
            )
        except (ValueError, RuntimeError, OSError) as exc:
            return ToolOutput(f"shell execution failed: {exc}", is_error=True)

        payload = redact_event_data(
            result.to_dict(),
            max_str_chars=max(400, self._max_output_bytes),
        )
        is_error = result.timed_out or result.exit_code != 0
        return ToolOutput(json.dumps(payload, ensure_ascii=False), is_error=is_error)

    def as_tool_spec(self) -> ToolSpec:
        max_cmd_args = max(cmd.max_args for cmd in self._commands.values())
        properties: dict[str, Any] = {
            "command": {
                "type": "string",
                "enum": list(self._commands.keys()),
                "description": "Allowlisted command identifier to execute.",
            },
            "args": {
                "type": "array",
                "items": {
                    "type": "string",
                    "minLength": 1,
                    "pattern": r"^[^\u0000\r\n]+$",
                },
                "maxItems": max_cmd_args,
                "default": [],
                "description": "Allowlisted command-line arguments passed as argv tokens.",
            },
            "cwd": {
                "type": "string",
                "minLength": 1,
                "description": "Optional working directory inside allowed_working_dirs.",
            },
        }
        if self._mutating:
            properties["method"] = {
                "type": "string",
                "enum": ["EXEC", "GET", "POST"],
                "description": "Optional approval method identifier for mutating commands.",
            }

        return ToolSpec(
            name=self._tool_name,
            description=self._description,
            parameters={
                "type": "object",
                "properties": properties,
                "required": ["command"],
                "additionalProperties": False,
            },
            handler=lambda arguments, context: self._execute_handler(arguments, context),
            mutating=self._mutating,
            timeout_s=self._timeout_s + self._cleanup_grace_s,
            path_params=("cwd",),
        )

    def command_tool_specs(self) -> tuple[ToolSpec, ...]:
        specs: list[ToolSpec] = []
        for cmd in self._commands.values():
            properties: dict[str, Any] = {
                "args": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "minLength": 1,
                        "pattern": r"^[^\u0000\r\n]+$",
                    },
                    "maxItems": cmd.max_args,
                    "default": [],
                },
                "cwd": {
                    "type": "string",
                    "minLength": 1,
                },
            }
            if cmd.mutating:
                properties["method"] = {
                    "type": "string",
                    "enum": ["EXEC", "GET", "POST"],
                }

            def _make_handler(cmd_name: str):
                def _handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
                    return self._execute_handler(arguments, context, fixed_command=cmd_name)

                return _handler

            desc = (
                cmd.description.strip()
                or f"Execute allowlisted command {cmd.name} without shell."
            )
            specs.append(
                ToolSpec(
                    name=cmd.name,
                    description=desc,
                    parameters={
                        "type": "object",
                        "properties": properties,
                        "additionalProperties": False,
                    },
                    handler=_make_handler(cmd.name),
                    mutating=cmd.mutating,
                    timeout_s=self._timeout_s + self._cleanup_grace_s,
                    path_params=("cwd",),
                )
            )
        return tuple(specs)


def build_shell_tool(
    *,
    allowed_commands: Sequence[ShellCommandSpec],
    working_dir: str | Path,
    allowed_working_dirs: Sequence[str | Path] = (),
    env: Mapping[str, str] | None = None,
    timeout_s: float = 10.0,
    cleanup_grace_s: float = 2.0,
    max_output_bytes: int = 32_768,
    tool_name: str = "shell_exec",
    description: str = (
        "Execute an allowlisted local command without a shell inside the "
        "restricted working directory."
    ),
    mutating: bool | None = None,
) -> ToolSpec:
    """Create a registered-ready scoped shell ToolSpec."""
    adapter = ShellAdapter(
        allowed_commands=allowed_commands,
        working_dir=working_dir,
        allowed_working_dirs=allowed_working_dirs,
        env=env,
        timeout_s=timeout_s,
        cleanup_grace_s=cleanup_grace_s,
        max_output_bytes=max_output_bytes,
        tool_name=tool_name,
        description=description,
        mutating=mutating,
    )
    return adapter.as_tool_spec()
