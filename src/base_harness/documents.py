"""Run-local pinned document bytes. This directory is never part of the public run DB."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path


def pin_document(directory: Path, identifier: str, data: bytes) -> str:
    if type(data) is not bytes:
        raise ValueError("document input must be immutable bytes")
    digest = hashlib.sha256(data).hexdigest()
    root = directory / ".documents"
    if root.is_symlink():
        raise ValueError("unsafe document directory")
    root.mkdir(mode=0o700, exist_ok=True)
    path = root / identifier
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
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
