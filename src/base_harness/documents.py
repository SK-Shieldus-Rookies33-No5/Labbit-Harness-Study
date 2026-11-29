"""Run-local pinned document bytes. This directory is never part of the public run DB."""

from __future__ import annotations

import hashlib
import os
import re
from contextlib import suppress
from pathlib import Path

DOCUMENT_MAX_COUNT = 20
DOCUMENT_MAX_BYTES = 1 << 20
DOCUMENT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def encode_documents(raw: object) -> dict[str, bytes] | None:
    """Validate the supplied-documents API shape, preserving UTF-8 encode errors."""
    if not isinstance(raw, dict) or len(raw) > DOCUMENT_MAX_COUNT:
        return None
    result = {}
    for identifier, text in raw.items():
        if (
            not isinstance(identifier, str)
            or not DOCUMENT_ID.fullmatch(identifier)
            or not isinstance(text, str)
        ):
            return None
        data = text.encode("utf-8")
        if len(data) > DOCUMENT_MAX_BYTES:
            return None
        result[identifier] = data
    return result


def pin_document(
    directory: Path | int, identifier: str, data: bytes, *, durable: bool = False
) -> str:
    if type(data) is not bytes:
        raise ValueError("document input must be immutable bytes")
    if not DOCUMENT_ID.fullmatch(identifier):
        raise ValueError("invalid document identifier")
    digest = hashlib.sha256(data).hexdigest()
    parent_fd = directory if isinstance(directory, int) else None
    root = ".documents" if parent_fd is not None else directory / ".documents"
    if isinstance(root, Path) and root.is_symlink():
        raise ValueError("unsafe document directory")
    with suppress(FileExistsError):
        os.mkdir(root, mode=0o700, dir_fd=parent_fd)
    document_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        descriptor = os.open(
            identifier, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=document_fd
        )
        try:
            with os.fdopen(descriptor, "wb") as output:
                output.write(data)
                if durable:
                    output.flush()
                    os.fsync(output.fileno())
            if durable:
                os.fsync(document_fd)
        except BaseException:
            os.unlink(identifier, dir_fd=document_fd)
            raise
    finally:
        os.close(document_fd)
    return digest


def read_document(directory: Path, identifier: str, digest: str) -> str:
    path = directory / ".documents" / identifier
    if path.is_symlink() or not path.is_file():
        raise ValueError("input_unavailable")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("input_unavailable")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("input_unavailable") from exc
