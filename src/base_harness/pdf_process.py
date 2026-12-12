"""Bounded pipe exchange for a running PDF parser."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import time
from typing import Literal


class ExchangeError(Exception):
    def __init__(
        self,
        reason: Literal["parser_timeout", "limit_exceeded", "parser_unavailable", "unreadable"],
    ) -> None:
        super().__init__(reason)
        self.reason = reason


def exchange(
    child: subprocess.Popen[bytes],
    data: bytes,
    deadline: float,
    limit: int,
) -> bytes:
    assert child.stdin is not None and child.stdout is not None and child.stderr is not None
    output = bytearray()
    stderr_size = 0
    remaining = memoryview(data)
    with selectors.DefaultSelector() as selector:
        for pipe in (child.stdin, child.stdout, child.stderr):
            os.set_blocking(pipe.fileno(), False)
            events = selectors.EVENT_WRITE if pipe is child.stdin else selectors.EVENT_READ
            selector.register(pipe, events)
        while selector.get_map():
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise ExchangeError("parser_timeout")
            for key, event in selector.select(budget):
                if event == selectors.EVENT_WRITE:
                    try:
                        remaining = remaining[os.write(key.fd, remaining[:65536]) :]
                    except BrokenPipeError:
                        remaining = remaining[len(remaining) :]
                    except BlockingIOError:
                        continue
                    if not remaining:
                        selector.unregister(key.fileobj)
                        child.stdin.close()
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                elif key.fileobj is child.stdout:
                    if len(output) + len(chunk) > limit:
                        raise ExchangeError("limit_exceeded")
                    output.extend(chunk)
                else:
                    stderr_size += len(chunk)
                    if stderr_size > 8192:
                        raise ExchangeError("limit_exceeded")
    try:
        status = child.wait(timeout=max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        raise ExchangeError("parser_timeout") from None
    if status in (-signal.SIGXCPU, -signal.SIGKILL):
        raise ExchangeError("parser_timeout")
    # prlimit reports a failure to exec the selected fixed binary using 126/127.
    if status in (126, 127):
        raise ExchangeError("parser_unavailable")
    if status != 0:
        raise ExchangeError("unreadable")
    return bytes(output)
