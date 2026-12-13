"""Private run attachments for the UI job service."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import sqlite3
import stat
import time
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from base_harness.documents import (
    DOCUMENT_MAX_BYTES,
    DOCUMENT_MAX_COUNT,
    pin_document,
)
from base_harness.errors import TrafficStoreBusy
from base_harness.run_db import NAME as RUN_DB_NAME
from base_harness.run_db import RunDB

NO_ATTACHMENTS = "none-v1"
MAX_START_BYTES = 2 * 1024 * 1024
_PREFIX = ".ui-attachments-"
_MANIFEST = "manifest.json"
_TEMP_MANIFEST = "manifest.tmp"
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_NONCE = re.compile(r"[0-9a-f]{32}")
_PIN_ID = re.compile(r"d(?:0[1-9]|1[0-9]|20)")
PDF_MEDIA_TYPE = "application/pdf"
_TEXT_MEDIA_TYPE = "text/plain"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_PDF_FINGERPRINT_PREFIX = "v2:"


def _valid_name(name: str) -> bool:
    return (
        1 <= len(name.encode("utf-8")) <= 255
        and bool(name.strip())
        and name not in {".", ".."}
        and "/" not in name
        and "\\" not in name
        and re.match(r"[a-zA-Z]:", name) is None
        and all(unicodedata.category(char) not in {"Cc", "Cf"} for char in name)
    )


def _pin_id(index: int) -> str:
    return f"d{index:02d}"


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )


def _fingerprint(nonce: str, manifest: bytes, version: int) -> str:
    domain = f"ui-attachments-v{version}\0".encode("ascii")
    digest = hashlib.sha256(domain + bytes.fromhex(nonce) + manifest).hexdigest()
    return _PDF_FINGERPRINT_PREFIX + digest if version == 2 else digest


def is_pdf_fingerprint(value: object) -> bool:
    return isinstance(value, str) and value.startswith(_PDF_FINGERPRINT_PREFIX)


def _decode_pdf(value: object) -> bytes:
    if not isinstance(value, str) or len(value) > 4 * ((DOCUMENT_MAX_BYTES + 2) // 3):
        raise ValueError("invalid PDF encoding")
    if len(value) % 4 or len(value) // 4 * 3 - (len(value) - len(value.rstrip("="))) > (
        DOCUMENT_MAX_BYTES
    ):
        raise ValueError("invalid PDF encoding")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid PDF encoding") from exc
    if base64.b64encode(data).decode("ascii") != value:
        raise ValueError("invalid PDF encoding")
    return data


@dataclass(frozen=True)
class Attachments:
    pins: dict[str, bytes]
    manifest: bytes
    pdf_ids: tuple[str, ...] = ()

    @property
    def version(self) -> int:
        return 2 if self.pdf_ids else 1

    @classmethod
    def parse(cls, raw: object) -> Attachments:
        if not isinstance(raw, list) or len(raw) > DOCUMENT_MAX_COUNT:
            raise ValueError("invalid attachments")
        pins: dict[str, bytes] = {}
        items = []
        pdf_ids = []
        total = 0
        for index, item in enumerate(raw, 1):
            if not isinstance(item, dict):
                raise ValueError("invalid attachments")
            name = item.get("name")
            if not isinstance(name, str) or not _valid_name(name):
                raise ValueError("invalid attachments")
            identifier = _pin_id(index)
            if item.keys() == {"name", "text"}:
                text = item["text"]
                if not isinstance(text, str) or "\0" in text:
                    raise ValueError("invalid attachments")
                data = text.encode("utf-8")
                media_type = _TEXT_MEDIA_TYPE
            elif (
                item.keys() == {"name", "media_type", "data_base64"}
                and item["media_type"] == PDF_MEDIA_TYPE
            ):
                data = _decode_pdf(item["data_base64"])
                media_type = PDF_MEDIA_TYPE
                pdf_ids.append(identifier)
            else:
                raise ValueError("invalid attachments")
            total += len(data)
            if len(data) > DOCUMENT_MAX_BYTES or total > MAX_START_BYTES:
                raise ValueError("invalid attachments")
            pins[identifier] = data
            items.append({
                "id": identifier,
                "name": name,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "media_type": media_type,
            })
        if not pdf_ids:
            for item in items:
                del item["media_type"]
        return cls(pins, _json_bytes(items), tuple(pdf_ids))

    def fingerprint(self, nonce: str) -> str:
        return _fingerprint(nonce, self.manifest, self.version)

    def matches(self, nonce: object, fingerprint: str) -> bool:
        return (
            isinstance(nonce, str)
            and _NONCE.fullmatch(nonce) is not None
            and self.fingerprint(nonce) == fingerprint
        )


@contextmanager
def _directory(name: Path | str, *, parent: int | None = None) -> Iterator[int]:
    fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _read_file(parent: int, name: str) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > DOCUMENT_MAX_BYTES
        ):
            raise ValueError("invalid attachment file")
        raw = source.read(DOCUMENT_MAX_BYTES + 1)
    if len(raw) != info.st_size:
        raise ValueError("attachment file changed")
    return raw


@dataclass(frozen=True)
class AttachmentReservation:
    out_dir: Path
    run_id: str
    nonce: str
    fingerprint: str

    @classmethod
    def from_row(cls, out_dir: Path, row: dict[str, Any]) -> AttachmentReservation:
        run_id, nonce = row["attachment_run_id"], row["attachment_nonce"]
        if (
            not isinstance(run_id, str)
            or not _RUN_ID.fullmatch(run_id)
            or ".." in run_id
            or not isinstance(nonce, str)
            or not _NONCE.fullmatch(nonce)
        ):
            raise ValueError("invalid attachment reservation")
        return cls(out_dir, run_id, nonce, row["attachment_fingerprint"])

    @property
    def run_dir(self) -> Path:
        return self.out_dir / self.run_id

    @property
    def _name(self) -> str:
        return _PREFIX + self.nonce

    @contextmanager
    def _run_directory(self) -> Iterator[int]:
        with _directory(self.out_dir) as output, _directory(self.run_id, parent=output) as run:
            yield run

    def write(self, attachments: Attachments) -> None:
        if not attachments.pins:
            raise ValueError("cannot reserve empty attachments")
        if attachments.fingerprint(self.nonce) != self.fingerprint:
            raise ValueError("attachment reservation mismatch")
        with _directory(self.out_dir) as out, _directory(self.run_id, parent=out) as run:
            os.mkdir(self._name, mode=0o700, dir_fd=run)
            os.fsync(out)
            os.fsync(run)
            with _directory(self._name, parent=run) as private:
                for identifier, data in attachments.pins.items():
                    pin_document(private, identifier, data, durable=True)
                fd = os.open(
                    _TEMP_MANIFEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=private
                )
                with os.fdopen(fd, "wb") as manifest:
                    manifest.write(
                        _json_bytes(
                            {
                                "nonce": self.nonce,
                                "version": attachments.version,
                                "items": json.loads(attachments.manifest),
                            }
                        )
                    )
                    manifest.flush()
                    os.fsync(manifest.fileno())
                os.replace(_TEMP_MANIFEST, _MANIFEST, src_dir_fd=private, dst_dir_fd=private)
                os.fsync(private)

    def read(self) -> list[dict[str, str | int]]:
        summaries, _ = self._read()
        return summaries

    def read_pdf(self, identifier: str) -> bytes | None:
        _, data = self._read(pdf_id=identifier)
        return data

    def _read(
        self, *, pdf_id: str | None = None,
    ) -> tuple[list[dict[str, str | int]], bytes | None]:
        with self._run_directory() as run, _directory(self._name, parent=run) as private:
            raw = _read_file(private, _MANIFEST)
            manifest = json.loads(raw)
            if not isinstance(manifest, dict) or manifest.keys() != {"version", "nonce", "items"}:
                raise ValueError("invalid attachment manifest")
            items = manifest["items"]
            version = manifest["version"]
            if (
                type(version) is not int
                or version not in (1, 2)
                or manifest["nonce"] != self.nonce
                or not isinstance(items, list)
                or not 1 <= len(items) <= DOCUMENT_MAX_COUNT
                or _json_bytes(manifest) != raw
                or _fingerprint(self.nonce, _json_bytes(items), version) != self.fingerprint
            ):
                raise ValueError("attachment manifest mismatch")
            keys = {"id", "name", "size_bytes", "sha256"}
            if version == 2:
                keys.add("media_type")
            result: list[dict[str, str | int]] = []
            pdfs = set()
            total = 0
            for index, item in enumerate(items, 1):
                identifier = _pin_id(index)
                if (
                    not isinstance(item, dict)
                    or item.keys() != keys
                    or item["id"] != identifier
                    or not isinstance(item["name"], str)
                    or not _valid_name(item["name"])
                    or type(item["size_bytes"]) is not int
                    or not 0 <= item["size_bytes"] <= DOCUMENT_MAX_BYTES
                    or not isinstance(item["sha256"], str)
                    or not _DIGEST.fullmatch(item["sha256"])
                    or item.get("media_type", _TEXT_MEDIA_TYPE) not in
                    (_TEXT_MEDIA_TYPE, PDF_MEDIA_TYPE)
                ):
                    raise ValueError("invalid attachment manifest item")
                total += item["size_bytes"]
                summary = {"name": item["name"], "size_bytes": item["size_bytes"]}
                if item.get("media_type") == PDF_MEDIA_TYPE:
                    pdfs.add(identifier)
                    summary.update(id=identifier, media_type=PDF_MEDIA_TYPE)
                result.append(summary)
            if total > MAX_START_BYTES or (version == 2 and not pdfs):
                raise ValueError("invalid attachment manifest items")
            with _directory(".documents", parent=private) as documents:
                if set(os.listdir(documents)) != {item["id"] for item in items}:
                    raise ValueError("attachment file set mismatch")
                if pdf_id is not None and pdf_id not in pdfs:
                    return result, None
                selected = None
                for item in items:
                    if pdf_id is not None and item["id"] != pdf_id:
                        continue
                    data = _read_file(documents, item["id"])
                    if len(data) != item["size_bytes"] or (
                        hashlib.sha256(data).hexdigest() != item["sha256"]
                    ):
                        raise ValueError("attachment contents mismatch")
                    if pdf_id is not None:
                        selected = data
                return result, selected

    def archive_status(self) -> Literal["absent", "initialized", "unknown"]:
        """Identify a reserved run without creating a database or ignoring its WAL."""
        try:
            with self._run_directory() as run:
                owned = self._has_private_directory(run)
                try:
                    info = os.stat(RUN_DB_NAME, dir_fd=run, follow_symlinks=False)
                except FileNotFoundError:
                    return "absent"
                if not owned or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    return "unknown"
                try:
                    with RunDB(self.run_dir / RUN_DB_NAME).connect(
                        live=True, deadline=time.monotonic() + 0.1
                    ) as db:
                        if not db.execute("SELECT 1 FROM main.sqlite_schema LIMIT 1").fetchone():
                            return "absent"
                        RunDB.identity(db, self.run_id)
                except FileNotFoundError:
                    return "unknown"
                return "initialized"
        except FileNotFoundError:
            return "absent"
        except (OSError, ValueError, sqlite3.Error, TrafficStoreBusy):
            return "unknown"

    def _has_private_directory(self, run: int) -> bool:
        try:
            with _directory(self._name, parent=run):
                return True
        except FileNotFoundError as exc:
            if any(name.startswith(_PREFIX) for name in os.listdir(run)):
                raise ValueError("attachment reservation mismatch") from exc
            return False

    def cleanup(self) -> None:
        """Remove only the reserved pins and manifest, allowing interrupted cleanup to resume."""
        with suppress(FileNotFoundError), self._run_directory() as run:
            if not self._has_private_directory(run):
                return
            with _directory(self._name, parent=run) as private:
                if set(os.listdir(private)) - {_MANIFEST, _TEMP_MANIFEST, ".documents"}:
                    raise ValueError("unexpected attachment directory entry")
                with suppress(FileNotFoundError):
                    with _directory(".documents", parent=private) as pins:
                        ids = os.listdir(pins)
                        if any(not _PIN_ID.fullmatch(identifier) for identifier in ids):
                            raise ValueError("unexpected attachment pin")
                        for identifier in ids:
                            os.unlink(identifier, dir_fd=pins)
                        os.fsync(pins)
                    os.rmdir(".documents", dir_fd=private)
                for name in (_MANIFEST, _TEMP_MANIFEST):
                    with suppress(FileNotFoundError):
                        os.unlink(name, dir_fd=private)
                os.fsync(private)
            os.rmdir(self._name, dir_fd=run)
            os.fsync(run)

    def cleanup_complete(self) -> bool:
        try:
            with self._run_directory() as run:
                if self._has_private_directory(run):
                    return False
                os.fsync(run)
        except FileNotFoundError:
            return True
        return True
