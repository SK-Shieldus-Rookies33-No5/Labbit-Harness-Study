"""Bounded PDF inspection for the UI service."""

from __future__ import annotations

import os
import re
import selectors
import signal
import subprocess
import threading
import time
import unicodedata
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from typing import Any

MAX_ANALYSIS_REQUEST_BYTES = 1024
PARSER_TIMEOUT = 10.0
_PAGE_TEXT_BYTES = 4096
_PRLIMIT = "/usr/bin/prlimit"
_PDFINFO = "/usr/bin/pdfinfo"
_PDFTOTEXT = "/usr/bin/pdftotext"
_HEADER = re.compile(rb"%PDF-(?:1\.[0-7]|2\.0)(?![0-9])")
_START_ERRORS = {
    "pdf_unreadable": (400, "PDF structure could not be read"),
    "pdf_encrypted": (400, "Encrypted PDFs are not supported"),
    "pdf_limit_exceeded": (400, "PDF exceeds the supported limits"),
    "pdf_parser_unavailable": (503, "PDF parser is unavailable"),
    "pdf_parser_busy": (503, "PDF parser is busy"),
    "pdf_parser_timeout": (503, "PDF parser timed out"),
}


class PdfAnalysisError(Exception):
    def __init__(self, status: int, code: str, message: str, *, page: int | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.page = page

    def payload(self) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.page is not None:
            error["page"] = self.page
        return {"error": error}


def pdf_start_error(code: str) -> PdfAnalysisError | None:
    entry = _START_ERRORS.get(code)
    return PdfAnalysisError(entry[0], code, entry[1]) if entry else None


class PdfParser:
    def __init__(self) -> None:
        self._slots = threading.BoundedSemaphore(2)

    @contextmanager
    def _session(self) -> Iterator[float]:
        if not self._slots.acquire(blocking=False):
            raise _parser_error("pdf_parser_busy")
        try:
            yield time.monotonic() + PARSER_TIMEOUT
        finally:
            self._slots.release()

    def _run(self, args: tuple[str, ...], data: bytes, deadline: float, limit: int) -> bytes:
        if time.monotonic() >= deadline:
            raise _parser_error("pdf_parser_timeout")
        if not all(
            os.path.isfile(path) and os.access(path, os.X_OK) for path in (_PRLIMIT, args[0])
        ):
            raise _parser_error("pdf_parser_unavailable")
        try:
            child = subprocess.Popen(
                (_PRLIMIT, "--as=268435456", "--cpu=2:2", "--", *args),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd="/",
                env={"LC_ALL": "C", "PATH": ""},
                close_fds=True,
                start_new_session=True,
            )
        except OSError:
            raise _parser_error("pdf_parser_unavailable") from None
        with child:
            try:
                return _exchange(child, data, deadline, limit)
            finally:
                if child.returncode is None:
                    with suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)

    def validate(self, originals: Iterable[bytes]) -> None:
        with self._session() as deadline:
            for data in originals:
                self._page_count(data, deadline)

    def _page_count(self, data: bytes, deadline: float) -> int:
        header = _HEADER.search(data[:1025])
        if header is None or header.end() > 1024 or b"%%EOF" not in data[-1024:]:
            raise _parser_error("pdf_unreadable")
        output = self._run((_PDFINFO, "-"), data, deadline, 16 * 1024)
        pages = re.findall(rb"(?m)^Pages:[ \t]*([^\r\n]*)", output)
        encrypted = re.findall(rb"(?m)^Encrypted:[ \t]*([^\r\n]*)", output)
        if (
            len(pages) != 1
            or not re.fullmatch(rb"[0-9]+[ \t]*", pages[0])
            or len(encrypted) != 1
            or not re.fullmatch(rb"(?:no|yes(?: \([^()\r\n]+\))?)[ \t]*", encrypted[0])
        ):
            raise _parser_error("pdf_unreadable")
        count = pages[0].strip().lstrip(b"0")
        if not count:
            raise _parser_error("pdf_unreadable")
        if encrypted[0].startswith(b"yes"):
            raise _parser_error("pdf_encrypted")
        if len(count) > 4 or int(count) > 2000:
            raise _parser_error("pdf_limit_exceeded")
        return int(count)

    def extract(self, data: bytes, pages: list[int]) -> list[dict[str, Any]]:
        try:
            with self._session() as deadline:
                count = self._page_count(data, deadline)
                if any(page > count for page in pages):
                    raise PdfAnalysisError(400, "invalid_pages", "Page is outside the document")
                return [self._page(data, page, deadline) for page in pages]
        except PdfAnalysisError as exc:
            if exc.code == "pdf_limit_exceeded":
                raise PdfAnalysisError(422, exc.code, exc.message) from None
            raise

    def _page(self, data: bytes, page: int, deadline: float) -> dict[str, Any]:
        number = str(page)
        raw = self._run(
            (_PDFTOTEXT, "-f", number, "-l", number, "-enc", "UTF-8", "-", "-"),
            data,
            deadline,
            64 * 1024,
        )
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            raise _parser_error("pdf_unreadable") from None
        text = "".join(c for c in text if c in "\t\n\r" or unicodedata.category(c) != "Cc")
        text = text.strip()
        if not any(not c.isspace() and not unicodedata.category(c).startswith("C") for c in text):
            raise PdfAnalysisError(
                422, "pdf_page_no_text", "Page contains no readable text", page=page
            )
        encoded = text.encode("utf-8")
        return {
            "page": page,
            "text": encoded[:_PAGE_TEXT_BYTES].decode("utf-8", errors="ignore"),
            "truncated": len(encoded) > _PAGE_TEXT_BYTES,
        }


def _parser_error(code: str) -> PdfAnalysisError:
    status, message = _START_ERRORS[code]
    return PdfAnalysisError(status, code, message)


def _exchange(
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
                raise _parser_error("pdf_parser_timeout")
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
                        raise _parser_error("pdf_limit_exceeded")
                    output.extend(chunk)
                else:
                    stderr_size += len(chunk)
                    if stderr_size > 8192:
                        raise _parser_error("pdf_limit_exceeded")
    try:
        status = child.wait(timeout=max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        raise _parser_error("pdf_parser_timeout") from None
    if status in (-signal.SIGXCPU, -signal.SIGKILL):
        raise _parser_error("pdf_parser_timeout")
    # prlimit reports a failure to exec the selected fixed binary using 126/127.
    if status in (126, 127):
        raise _parser_error("pdf_parser_unavailable")
    if status != 0:
        raise _parser_error("pdf_unreadable")
    return bytes(output)
