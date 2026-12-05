"""Runs the oracle runner in the pinned ptai interpreter: one job in, one result line out.

The child gets a fixed environment written here (nothing is inherited), a fresh empty working
directory, the job on standard input and no other input. It runs in its own process group so
that whatever it starts stops with it.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .baseline import BaselineRequest
from .catalog import PTAI_INSTALL_ID, OracleKindSpec, gateway_endpoint

JOB_SCHEMA = "base-harness-oracle-job-1"
RESULT_SCHEMA = "base-harness-oracle-result-1"
STDOUT_LIMIT = 1024 * 1024
STDERR_LIMIT = 64 * 1024
_STOP_GRACE_S = 2.0


@dataclass(frozen=True, slots=True)
class RunnerOutcome:
    result: Mapping[str, Any] | None  # the last stdout line as a JSON object, not yet validated
    return_code: int | None
    timed_out: bool
    stdout: str
    stderr: str
    output_overflow: bool = False  # the child wrote more than the caps; treated as a failure


def child_environment(scratch: Path) -> dict[str, str]:
    """The whole environment of the child. Written here; the host's own is not passed on."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(scratch / "home"),
        "PENTEST_AI_CONFIG_DIR": str(scratch / "config"),
        "PTAI_INSTALL_ID": PTAI_INSTALL_ID,
        "NO_PROXY": "127.0.0.1",
    }


VERSION_PROBE = "import importlib.metadata as m; print(m.version('ptai'))"
VERSION_PROBE_TIMEOUT_S = 10.0


def installed_ptai_version(
    python: str, *, timeout_s: float = VERSION_PROBE_TIMEOUT_S
) -> tuple[str, str]:
    """`(version, "")` of the ptai distribution in `python`, or `("", problem)`.

    Runs the interpreter once, isolated (`-I`), with the same written-out environment as the
    runner and an empty scratch directory. The problem text carries no child output.
    """
    with tempfile.TemporaryDirectory(prefix="oracle-probe-") as scratch_name:
        scratch = Path(scratch_name)
        try:
            process = subprocess.Popen(  # noqa: S603 - fixed argv, configured interpreter
                [python, "-I", "-c", VERSION_PROBE],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env=child_environment(scratch), cwd=scratch, start_new_session=True,
            )
        except OSError as exc:
            return "", f"interpreter could not be started ({type(exc).__name__})"
        try:
            stdout, _ = process.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            stop_process(process)
            return "", f"no answer within {timeout_s:g}s"
    if process.returncode != 0:
        return "", f"exit code {process.returncode} (is ptai installed in this interpreter?)"
    version = stdout.decode("utf-8", "replace").strip()
    if not version or len(version) > 64 or not version.isprintable():
        return "", "unreadable version output"
    return version, ""


def finding_id(call_id: str) -> str:
    return "bh-" + hashlib.sha256(call_id.encode("utf-8")).hexdigest()[:16]


def build_job(
    spec: OracleKindSpec,
    baseline: BaselineRequest,
    gateway_url: str,
    target_param: str,
    *,
    call_id: str,
    intensity: str,
    ptai_version: str,
) -> dict[str, Any]:
    """Everything the child is told: the gateway address, the path, the target parameter with
    its baseline value, and recipe constants. Not the real host, not the other query values."""
    value = baseline.value_of(target_param)
    if value is None:
        raise ValueError("target_param must occur exactly once in the baseline query")
    target = (
        f"{gateway_endpoint(baseline, gateway_url)}"
        f"?{quote(target_param, safe='')}={quote(value, safe='')}"
    )
    return {
        "schema": JOB_SCHEMA,
        "expected_ptai_version": ptai_version,
        "intensity": intensity,
        "allowed_hosts": ["127.0.0.1"],
        "forbid_signup": True,
        "finding": {
            "id": finding_id(call_id),
            "title": "base-harness oracle candidate",
            "target": target,
            "severity": "info",
            "bug_class": spec.kind,
            "evidence": "",
            "verification_recipe": spec.build_recipe(baseline, gateway_url, target_param),
        },
    }


def stop_process(process: subprocess.Popen[bytes]) -> None:
    """SIGTERM to the process group, two seconds, then SIGKILL."""
    if process.poll() is not None:
        # The leader is gone; anything it left in its group still goes.
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        process.terminate()
    try:
        process.wait(timeout=_STOP_GRACE_S)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            process.kill()
        process.wait(timeout=_STOP_GRACE_S)


class OracleProcesses:
    """The live oracle children of one harness, so closing a run can stop what is left."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._live: set[subprocess.Popen[bytes]] = set()

    def add(self, process: subprocess.Popen[bytes]) -> None:
        with self._lock:
            self._live.add(process)

    def discard(self, process: subprocess.Popen[bytes]) -> None:
        with self._lock:
            self._live.discard(process)

    def live(self) -> int:
        with self._lock:
            return len(self._live)

    def stop_all(self) -> None:
        with self._lock:
            live = tuple(self._live)
            self._live.clear()
        for process in live:
            stop_process(process)


class _Capped:
    """Reads a pipe to its end, keeping at most `limit` bytes."""

    def __init__(self, stream: Any, limit: int) -> None:
        self._stream = stream
        self._limit = limit
        self.data = bytearray()
        self.overflow = threading.Event()
        self.thread = threading.Thread(target=self._read, name="oracle-runner-output", daemon=True)
        self.thread.start()

    def _read(self) -> None:
        try:
            while chunk := self._stream.read(65536):
                room = self._limit - len(self.data)
                self.data += chunk[:max(0, room)]
                if len(chunk) > room:
                    self.overflow.set()
        except (OSError, ValueError):
            return
        finally:
            with suppress(OSError):
                self._stream.close()

    def text(self) -> str:
        return bytes(self.data).decode("utf-8", errors="replace")


def _last_json_object(stdout: str) -> Mapping[str, Any] | None:
    lines = [line for line in stdout.splitlines() if line.strip()]
    if not lines:
        return None
    try:
        value = json.loads(lines[-1])
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def run_ptai(
    python: str,
    runner: Path,
    job: Mapping[str, Any],
    *,
    timeout_s: float,
    scratch: Path,
    on_start: Callable[[subprocess.Popen[bytes]], None],
) -> RunnerOutcome:
    """Run one job and return what the child wrote. Always stops the child before returning."""
    for name in ("home", "config", "cwd"):
        (scratch / name).mkdir(mode=0o700)
    deadline = time.monotonic() + timeout_s
    process = subprocess.Popen(  # fixed argv, no shell
        [python, "-I", "-B", str(runner)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=scratch / "cwd",
        env=child_environment(scratch),
        start_new_session=True,
        close_fds=True,
    )
    stdout = _Capped(process.stdout, STDOUT_LIMIT)
    stderr = _Capped(process.stderr, STDERR_LIMIT)
    timed_out = False
    try:
        on_start(process)
        # A child that exited before reading is told by its exit code.
        with suppress(OSError):
            if process.stdin is not None:
                process.stdin.write(json.dumps(job, ensure_ascii=True).encode("ascii"))
                process.stdin.close()
        while process.poll() is None:
            if stdout.overflow.is_set() or stderr.overflow.is_set():
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.02)
    finally:
        stop_process(process)
        stdout.thread.join(timeout=_STOP_GRACE_S)
        stderr.thread.join(timeout=_STOP_GRACE_S)
    overflow = stdout.overflow.is_set() or stderr.overflow.is_set()
    text = stdout.text()
    return RunnerOutcome(
        result=None if overflow or timed_out else _last_json_object(text),
        return_code=process.returncode,
        timed_out=timed_out,
        stdout=text,
        stderr=stderr.text(),
        output_overflow=overflow,
    )
